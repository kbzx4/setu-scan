"""Static scanner: Python AST, multi-language regex, and key/certificate files."""

from __future__ import annotations

import ast
import os
import re
import warnings
from bisect import bisect_right
from collections.abc import Callable, Iterator
from pathlib import Path

import pathspec
from cryptography.hazmat.primitives import serialization

from setu_scan.algorithms import (
    curve_spec, hash_spec, jose_specs, parse_cipher_suite, pqc_spec,
)  # fmt: skip
from setu_scan.certs import (
    PARSE_ERRORS, PEM_BLOCK, describe_key, describe_private_pem, load_certificate,
)  # fmt: skip
from setu_scan.models import AlgoSpec, AssetType, Detector, Finding, ScanResult, Usage

MAX_FILE_BYTES = 2 * 1024 * 1024

SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "venv", ".venv", "__pycache__", "site-packages",
    ".tox", ".nox", ".mypy_cache", ".pytest_cache", ".ruff_cache",
}  # fmt: skip
# Lock files are full of integrity hashes that are not application crypto.
SKIP_FILES = {
    "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "go.sum",
    "composer.lock",
}  # fmt: skip
PYTHON_EXT = {".py", ".pyw"}
CODE_EXT = {
    ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".java", ".kt", ".go",
    ".c", ".h", ".cc", ".cpp", ".cxx", ".hpp",
}  # fmt: skip
CONFIG_EXT = {
    ".env", ".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".cnf",
    ".properties", ".xml", ".config",
}  # fmt: skip
CONFIG_NAMES = {"sshd_config", "ssh_config"}
KEY_EXT = {".pem", ".crt", ".cer", ".der", ".key"}
KEYSTORE_EXT = {".p12", ".pfx", ".jks", ".keystore"}
KEY_NAMES = {"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"}


# --------------------------------------------------------------------------- file discovery


class _GitIgnore:
    """Evaluates nested .gitignore files; the deepest matching rule wins, as in git."""

    def __init__(self, root: Path) -> None:
        self._specs: list[tuple[Path, pathspec.GitIgnoreSpec]] = []
        # Rules above the scan root still apply when scanning a subdirectory of a repository.
        if (root / ".git").exists():
            return
        parents: list[Path] = []
        for parent in root.parents:
            parents.append(parent)
            if (parent / ".git").exists():
                for directory in reversed(parents):
                    self.load(directory)
                break

    def load(self, directory: Path) -> None:
        try:
            text = (directory / ".gitignore").read_text(encoding="utf-8", errors="replace")
            self._specs.append((directory, pathspec.GitIgnoreSpec.from_lines(text.splitlines())))
        except (OSError, ValueError):
            pass

    def ignored(self, path: Path, *, is_dir: bool) -> bool:
        for directory, spec in reversed(self._specs):
            if not path.is_relative_to(directory):
                continue
            rel = path.relative_to(directory).as_posix() + ("/" if is_dir else "")
            verdict = spec.check_file(rel).include
            if verdict is not None:
                return verdict
        return False


def iter_files(root: Path, result: ScanResult, *, use_gitignore: bool = True) -> Iterator[Path]:
    """Yield candidate files below ``root``, recording ignored paths on ``result``."""
    if root.is_file():
        yield root
        return
    ignore = _GitIgnore(root) if use_gitignore else None

    def on_error(exc: OSError) -> None:
        result.warnings.append(f"Cannot read directory {exc.filename}: {exc.strerror}")

    for current, dirs, files in os.walk(root, onerror=on_error):
        here = Path(current)
        if ignore:
            ignore.load(here)
        kept = []
        for name in sorted(dirs):
            path = here / name
            if name in SKIP_DIRS or (path / "pyvenv.cfg").exists():
                continue
            if ignore and ignore.ignored(path, is_dir=True):
                result.paths_ignored += 1
                continue
            kept.append(name)
        dirs[:] = kept
        for name in sorted(files):
            path = here / name
            if ignore and ignore.ignored(path, is_dir=False):
                result.paths_ignored += 1
            elif name not in SKIP_FILES:
                yield path


def _decode(data: bytes) -> str:
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):  # e.g. files written by PowerShell 5
        return data.decode("utf-16", errors="replace")
    return data.decode("utf-8-sig", errors="replace")


# --------------------------------------------------------------------------- Python AST

_ASYM = "cryptography.hazmat.primitives.asymmetric."
_CIPHERS = "cryptography.hazmat.primitives.ciphers."
_HASHES = "cryptography.hazmat.primitives.hashes."
_LIBRARIES = {"cryptography", "Crypto", "hashlib", "hmac", "ssl", "jwt", "jose", "ecdsa", "oqs"}
_MENTIONS_LIBRARY = re.compile(rb"\b(?:Cryptodome|" + "|".join(_LIBRARIES).encode() + rb")\b")
_IMPORT_TRACKED = {"cryptography", "Crypto", "Cryptodome", "hashlib", "ssl", "jwt", "ecdsa"}

_SYMMETRIC = {
    "AES": "AES", "AES128": "AES", "AES256": "AES", "DES": "DES", "DES3": "3DES",
    "TripleDES": "3DES", "ARC4": "RC4", "ARC2": "RC2", "RC2": "RC2", "Blowfish": "Blowfish",
    "CAST": "CAST5", "CAST5": "CAST5", "IDEA": "IDEA", "SEED": "SEED", "Camellia": "Camellia",
    "SM4": "SM4", "ChaCha20": "ChaCha20", "Salsa20": "Salsa20",
    "ChaCha20_Poly1305": "ChaCha20-Poly1305", "ChaCha20Poly1305": "ChaCha20-Poly1305",
}  # fmt: skip
_AEAD_MODES = {"AESGCM": "gcm", "AESGCMSIV": "gcm-siv", "AESCCM": "ccm", "AESOCB3": "ocb",
               "AESSIV": "siv"}  # fmt: skip
_ENC = Usage.ENCRYPTION
_SIG = Usage.SIGNATURE
_KEX = Usage.KEY_EXCHANGE
_GEN = Usage.KEY_GENERATION


class _PythonAnalyzer:
    """Resolves imported names to qualified names and maps them to algorithms."""

    def __init__(self, tree: ast.Module, location: str, result: ScanResult) -> None:
        self.tree = tree
        self.location = location
        self.result = result
        self.aliases: dict[str, str] = {}
        self.imports: dict[str, int] = {}  # local name -> import line
        self.constants: dict[str, ast.expr | None] = {}  # None: assigned more than once
        self.parents: dict[int, ast.AST] = {}
        self.consumed: set[int] = set()
        self.seen: set[tuple[int, AlgoSpec]] = set()
        self.used_names: set[str] = set()

    def run(self) -> None:
        nodes = list(ast.walk(self.tree))  # breadth first, so outer calls precede their arguments
        for node in nodes:  # type annotations mention algorithms without using them
            if isinstance(node, (ast.arg, ast.AnnAssign)):
                self._consume(node.annotation)
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self._consume(node.returns)
        for node in nodes:
            for child in ast.iter_child_nodes(node):
                self.parents[id(child)] = node
            self._collect_names(node)
        # Calls that combine an algorithm and a mode go first: they consume those nodes, which
        # may have been assigned to variables elsewhere in the file.
        calls = [node for node in nodes if isinstance(node, ast.Call)]
        for call in sorted(calls, key=lambda c: not self._combines_mode(c)):
            self._visit_call(call)
        for node in nodes:
            if isinstance(node, (ast.Name, ast.Attribute)):
                self._visit_reference(node)
        for name, line in self.imports.items():
            if name not in self.used_names:
                spec, _ = self._reference_spec(self.aliases[name], None)
                if spec:
                    self._add(line, spec, self.aliases[name], "imported but not called in this file")

    # -- name resolution

    def _collect_names(self, node: ast.AST) -> None:
        if isinstance(node, ast.Import):
            for item in node.names:
                self._track_library(item.name, node.lineno)
                top = item.name.split(".")[0]
                local, full = (item.asname, item.name) if item.asname else (top, top)
                self.aliases[local] = _normalise(full)
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            self._track_library(node.module, node.lineno)
            for item in node.names:
                local = item.asname or item.name
                full = _normalise(f"{node.module}.{item.name}")
                self.aliases[local] = full
                if full.split(".")[0] in _LIBRARIES:
                    self.imports[local] = node.lineno
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                self._bind(target, node.value)
        elif isinstance(node, ast.AnnAssign) and node.value:
            self._bind(node.target, node.value)
        elif isinstance(node, (ast.For, ast.AsyncFor, ast.comprehension, ast.AugAssign,
                               ast.NamedExpr)):  # fmt: skip
            self._bind(node.target, None)
        elif isinstance(node, ast.withitem) and node.optional_vars:
            self._bind(node.optional_vars, None)
        elif isinstance(node, ast.arg):
            self.constants[node.arg] = None  # parameters shadow; their value is unknown
        elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            if id(node) not in self.consumed:
                self.used_names.add(node.id)

    def _bind(self, target: ast.expr, value: ast.expr | None) -> None:
        if isinstance(target, ast.Name):
            self.constants[target.id] = None if target.id in self.constants else value
        elif isinstance(target, (ast.Tuple, ast.List)):
            for element in target.elts:
                self._bind(element, None)
        elif isinstance(target, ast.Starred):
            self._bind(target.value, None)

    def _track_library(self, module: str, line: int) -> None:
        top = module.split(".")[0]
        if top in _IMPORT_TRACKED:
            name = "pycryptodome" if top in {"Crypto", "Cryptodome"} else top
            self.result.libraries.setdefault(name, []).append(f"{self.location}:{line}")

    def _resolve(self, node: ast.AST | None) -> str | None:
        if isinstance(node, ast.Name):
            return self.aliases.get(node.id)
        if isinstance(node, ast.Attribute):
            base = self._resolve(node.value)
            return f"{base}.{node.attr}" if base else None
        return None

    def _deref(self, node: ast.expr | None) -> ast.expr | None:
        """Follow names bound exactly once in the file to their value."""
        for _ in range(5):
            if not isinstance(node, ast.Name) or node.id in self.aliases:
                break
            node = self.constants.get(node.id)
        return node

    def _const(self, node: ast.expr | None) -> object:
        value = self._deref(node)
        return value.value if isinstance(value, ast.Constant) else None

    def _int(self, node: ast.expr | None) -> int | None:
        value = self._const(node)
        return value if isinstance(value, int) and not isinstance(value, bool) else None

    def _key_bits(self, node: ast.expr | None) -> int | None:
        """Infer a symmetric key length from a literal or a random-bytes call."""
        value = self._deref(node)
        if isinstance(value, ast.Constant) and isinstance(value.value, bytes):
            return len(value.value) * 8
        if isinstance(value, ast.BinOp) and isinstance(value.op, ast.Mult):  # b"k" * 16
            for data, count in ((value.left, value.right), (value.right, value.left)):
                bits, times = self._key_bits(data), self._int(count)
                if bits and times:
                    return bits * times
        if isinstance(value, ast.Call):
            name = self._resolve(value.func) or ""
            if name in {"os.urandom", "secrets.token_bytes", "Crypto.Random.get_random_bytes"}:
                size = self._int(_arg(value, 0, "size", "nbytes", "n"))
                return size * 8 if size else None
            if name.endswith(".generate_key"):
                return self._int(_arg(value, 0, "bit_length"))
            if isinstance(value.func, ast.Attribute) and value.func.attr == "digest":
                inner = value.func.value
                inner_name = self._resolve(inner.func) if isinstance(inner, ast.Call) else None
                digest = {"hashlib.md5": 128, "hashlib.sha256": 256}
                return digest.get(inner_name or "")
        return None

    # -- visitors

    def _add(
        self, line: int, spec: AlgoSpec, symbol: str | None, context: str | None = None
    ) -> None:
        if (line, spec) in self.seen:
            return
        self.seen.add((line, spec))
        self.result.findings.append(
            Finding(
                asset_type=(
                    AssetType.PROTOCOL if spec.algorithm.startswith(("TLS", "SSL"))
                    else AssetType.ALGORITHM
                ),
                detector=Detector.PYTHON_AST,
                location=self.location,
                line=line,
                spec=spec,
                symbol=symbol,
                context=context,
            )
        )  # fmt: skip

    def _consume(self, node: ast.AST | None) -> None:
        if node is not None:
            self.consumed.update(id(n) for n in ast.walk(node))

    def _enclosing_method(self, node: ast.AST) -> str | None:
        """Name of the method whose argument list contains ``node``."""
        current = self.parents.get(id(node))
        while current is not None and not isinstance(current, ast.stmt):
            if isinstance(current, ast.Call) and isinstance(current.func, ast.Attribute):
                if self._resolve(current.func) is None:
                    return current.func.attr
            current = self.parents.get(id(current))
        return None

    def _visit_reference(self, node: ast.Name | ast.Attribute) -> None:
        if id(node) in self.consumed or not isinstance(node.ctx, ast.Load):
            return
        parent = self.parents.get(id(node))
        if isinstance(parent, ast.Attribute):  # only look at the complete dotted name
            return
        name = self._resolve(node)
        if name:
            spec, context = self._reference_spec(name, node)
            if spec:
                self._add(node.lineno, spec, name, context)

    def _combines_mode(self, node: ast.Call) -> bool:
        name = self._resolve(node.func) or ""
        return name.startswith((_CIPHERS, "Crypto.Cipher.")) and name.endswith((".Cipher", ".new"))

    def _visit_call(self, node: ast.Call) -> None:
        name = self._resolve(node.func)
        if name is None:
            self._visit_unresolved_call(node)
            return
        if id(node) in self.consumed:
            return
        specs = self._call_specs(name, node)
        if specs is not None:
            self._consume(node.func)
            for spec in specs:
                self._add(node.lineno, spec, name)

    def _visit_unresolved_call(self, node: ast.Call) -> None:
        """Methods on SSLContext objects, whose type cannot be resolved statically."""
        if "ssl" not in self.aliases.values() or not isinstance(node.func, ast.Attribute):
            return
        value = self._const(node.args[0]) if node.args else None
        if not isinstance(value, str):
            return
        if node.func.attr == "set_ciphers":
            for _, spec, _ in _regex_specs(value):
                self._add(node.lineno, spec, "ssl.SSLContext.set_ciphers")
        elif node.func.attr == "set_ecdh_curve":
            self._add(node.lineno, curve_spec(value, "ECDH", _KEX), "ssl.SSLContext.set_ecdh_curve")

    # -- algorithm knowledge

    def _reference_spec(
        self, name: str, node: ast.AST | None
    ) -> tuple[AlgoSpec | None, str | None]:
        """Map a qualified name that is mentioned (not specially handled) to an algorithm."""
        last = name.rsplit(".", 1)[-1]
        if name.startswith("hashlib."):
            return hash_spec(name.split(".")[1]), None
        if name.startswith(_HASHES):
            return hash_spec(name.removeprefix(_HASHES).split(".")[0]), None
        if name.startswith(_ASYM):
            return self._asymmetric_spec(name.removeprefix(_ASYM), node), None
        if name.startswith(_CIPHERS):
            rest = name.removeprefix(_CIPHERS).split(".")
            if rest[0] == "aead" and len(rest) > 1:
                if rest[1] in _AEAD_MODES:
                    return AlgoSpec(algorithm="AES", mode=_AEAD_MODES[rest[1]], usage=_ENC), None
                if rest[1] in _SYMMETRIC:
                    return AlgoSpec(algorithm=_SYMMETRIC[rest[1]], usage=_ENC), None
            if rest[0] == "algorithms" and len(rest) > 1 and rest[1] in _SYMMETRIC:
                bits = {"AES128": 128, "AES256": 256}.get(rest[1])
                return AlgoSpec(algorithm=_SYMMETRIC[rest[1]], key_size=bits, usage=_ENC), None
            if rest[:2] == ["modes", "ECB"]:
                return AlgoSpec(algorithm="Block cipher", mode="ecb", usage=_ENC), None
            return None, None
        if name.startswith("cryptography.fernet.") and last in {"Fernet", "MultiFernet"}:
            return AlgoSpec(algorithm="AES", key_size=128, mode="cbc", usage=_ENC), (
                "Fernet uses AES-128-CBC with HMAC-SHA-256"
            )
        if name.startswith("Crypto."):
            return self._pycryptodome_spec(name.split(".")[1:]), None
        if name.startswith("ssl."):
            return _tls_constant(last), None
        if name.startswith("ecdsa."):
            if last.startswith(("NIST", "SECP", "BRAINPOOL", "Ed")):
                return curve_spec(last, "ECDSA", _SIG), None
            if name.split(".")[1] in {"SigningKey", "VerifyingKey"}:
                return AlgoSpec(algorithm="ECDSA", usage=_SIG), None
        return None, None

    def _asymmetric_spec(self, rest: str, node: ast.AST | None) -> AlgoSpec | None:
        module, _, symbol = rest.partition(".")
        symbol = symbol.split(".")[0]
        if module == "rsa":
            return AlgoSpec(algorithm="RSA")
        if module == "dsa":
            return AlgoSpec(algorithm="DSA", usage=_SIG)
        if module == "dh":
            return AlgoSpec(algorithm="DH", usage=_KEX)
        if module in {"x25519", "x448", "ed25519", "ed448"}:
            return curve_spec(module)
        if module == "ec":
            if symbol == "ECDSA":
                return AlgoSpec(algorithm="ECDSA", usage=_SIG)
            if symbol == "ECDH":
                return AlgoSpec(algorithm="ECDH", usage=_KEX)
            if symbol.startswith(("SECP", "Brainpool")):
                return curve_spec(symbol)
            return AlgoSpec(algorithm="ECC")
        if module == "padding" and symbol in {"OAEP", "PKCS1v15", "PSS"}:
            method = self._enclosing_method(node) if node else None
            if symbol == "OAEP" or method in {"encrypt", "decrypt"}:
                return AlgoSpec(algorithm="RSA", usage=_ENC)
            return AlgoSpec(
                algorithm="RSA",
                usage=_SIG if symbol == "PSS" or method in {"sign", "verify"}
                else Usage.UNSPECIFIED,
            )  # fmt: skip
        return pqc_spec(module)

    def _pycryptodome_spec(self, parts: list[str]) -> AlgoSpec | None:
        if len(parts) < 2:
            return None
        package, module, *rest = parts
        symbol = rest[0] if rest else ""
        if package == "Cipher":
            if symbol == "MODE_ECB":
                return AlgoSpec(algorithm=_SYMMETRIC.get(module, module), mode="ecb", usage=_ENC)
            if symbol.startswith("MODE_") or symbol in {"block_size", "key_size"}:
                return None
            if module.startswith("PKCS1_"):
                return AlgoSpec(algorithm="RSA", usage=_ENC)
            if module in _SYMMETRIC:
                return AlgoSpec(algorithm=_SYMMETRIC[module], usage=_ENC)
        elif package == "Hash":
            return hash_spec(module)
        elif package == "PublicKey" and module in {"RSA", "DSA", "ECC", "ElGamal"}:
            return AlgoSpec(algorithm=module)
        elif package == "Signature":
            if module.lower() in {"pkcs1_15", "pss", "pkcs1_v1_5", "pkcs1_pss"}:
                return AlgoSpec(algorithm="RSA", usage=_SIG)
            if module.lower() == "eddsa":
                return AlgoSpec(algorithm="EdDSA", usage=_SIG)
            if module == "DSS":
                return AlgoSpec(algorithm="DSA/ECDSA", usage=_SIG)
        elif package == "Protocol" and module == "DH":
            return AlgoSpec(algorithm="ECDH", usage=_KEX)
        return None

    def _call_specs(self, name: str, call: ast.Call) -> list[AlgoSpec] | None:
        """Handle calls whose arguments carry parameters. None: treat as a plain reference."""
        if name in {"hashlib.new", "hashlib.pbkdf2_hmac", "hashlib.file_digest"}:
            index = 1 if name == "hashlib.file_digest" else 0
            digest = self._const(_arg(call, index, "name", "hash_name", "digest"))
            spec = hash_spec(digest) if isinstance(digest, str) else None
            return [spec] if spec else None
        if name in {"hmac.new", "hmac.digest", "hmac.HMAC"}:
            return self._hmac(call)

        if name == f"{_ASYM}rsa.generate_private_key":
            return [AlgoSpec(algorithm="RSA", key_size=self._int(_arg(call, 1, "key_size")),
                             usage=_GEN)]  # fmt: skip
        if name in {f"{_ASYM}dsa.generate_private_key", f"{_ASYM}dsa.generate_parameters"}:
            return [AlgoSpec(algorithm="DSA", key_size=self._int(_arg(call, 0, "key_size")),
                             usage=_GEN)]  # fmt: skip
        if name == f"{_ASYM}dh.generate_parameters":
            return [AlgoSpec(algorithm="DH", key_size=self._int(_arg(call, 1, "key_size")),
                             usage=_KEX)]  # fmt: skip
        if name in {f"{_ASYM}ec.generate_private_key", f"{_ASYM}ec.derive_private_key"}:
            return [self._curve_argument(
                call, 0 if name.endswith("generate_private_key") else 1, "ECC", _GEN
            )]  # fmt: skip
        if name in {f"{_CIPHERS}Cipher", f"{_CIPHERS}base.Cipher"}:
            return self._cipher(call)
        if name.startswith(f"{_CIPHERS}algorithms.") and name.split(".")[-1] in _SYMMETRIC:
            return [self._algorithm_call(name, call)]
        if name.startswith(f"{_CIPHERS}aead."):
            return self._aead(name.removeprefix(f"{_CIPHERS}aead."), call)

        if m := re.fullmatch(r"Crypto\.PublicKey\.(RSA|DSA|ElGamal)\.generate", name):
            return [AlgoSpec(algorithm=m[1], key_size=self._int(_arg(call, 0, "bits")),
                             usage=_GEN)]  # fmt: skip
        if name == "Crypto.PublicKey.ECC.generate":
            curve = self._const(_arg(call, 99, "curve"))
            return [curve_spec(curve, "ECC", _GEN) if isinstance(curve, str)
                    else AlgoSpec(algorithm="ECC", usage=_GEN)]  # fmt: skip
        if m := re.fullmatch(r"Crypto\.Cipher\.(\w+)\.new", name):
            return self._pycryptodome_cipher(m[1], call)

        if name in {"jwt.encode", "jose.jwt.encode"}:
            node = _arg(call, 2, "algorithm")
            alg = self._const(node) if node else "HS256"  # library default
            return jose_specs(alg) if isinstance(alg, str) else []
        if name in {"jwt.decode", "jose.jwt.decode"}:
            algorithms = self._deref(_arg(call, 2, "algorithms"))
            items = algorithms.elts if isinstance(algorithms, (ast.List, ast.Tuple, ast.Set)) else (
                [algorithms] if algorithms else []
            )  # fmt: skip
            values = [self._const(item) for item in items]
            return [s for v in values if isinstance(v, str) for s in jose_specs(v)]

        if name in {"ecdsa.SigningKey.generate", "ecdsa.keys.SigningKey.generate"}:
            if _arg(call, 0, "curve") is None:
                return [curve_spec("nist192p", "ECDSA", _GEN)]  # library default
            return [self._curve_argument(call, 0, "ECDSA", _GEN)]
        if name in {"oqs.KeyEncapsulation", "oqs.Signature"}:
            alg = self._const(_arg(call, 0, "alg_name"))
            spec = pqc_spec(alg) if isinstance(alg, str) else None
            return [spec] if spec else None
        return None

    def _hmac(self, call: ast.Call) -> list[AlgoSpec] | None:
        node = _arg(call, 2, "digestmod", "digest")
        value = self._const(node)
        name = value if isinstance(value, str) else (self._resolve(self._deref(node)) or "")
        spec = hash_spec(name.removesuffix(".new").rsplit(".", 1)[-1], Usage.MAC)
        if spec:
            self._consume(node)
        return [spec] if spec else None

    def _curve_argument(
        self, call: ast.Call, index: int, algorithm: str, usage: Usage
    ) -> AlgoSpec:
        node = _arg(call, index, "curve")
        value = self._deref(node)
        name = self._resolve(value.func if isinstance(value, ast.Call) else value)
        if not name:
            return AlgoSpec(algorithm=algorithm, usage=usage)
        self._consume(node)
        return curve_spec(name.rsplit(".", 1)[-1], algorithm, usage)

    def _algorithm_call(self, name: str, call: ast.Call) -> AlgoSpec:
        symbol = name.rsplit(".", 1)[-1]
        bits = {"AES128": 128, "AES256": 256}.get(symbol) or self._key_bits(_arg(call, 0, "key"))
        return AlgoSpec(algorithm=_SYMMETRIC[symbol], key_size=bits, usage=_ENC)

    def _cipher(self, call: ast.Call) -> list[AlgoSpec] | None:
        algorithm, mode = _arg(call, 0, "algorithm"), _arg(call, 1, "mode")
        target = self._deref(algorithm)
        name = self._resolve(target.func) if isinstance(target, ast.Call) else None
        if not isinstance(target, ast.Call) or not name or name.split(".")[-1] not in _SYMMETRIC:
            return None
        spec = self._algorithm_call(name, target)
        mode_value = self._deref(mode)
        mode_name = self._resolve(mode_value.func) if isinstance(mode_value, ast.Call) else None
        if mode_name:
            spec = spec.model_copy(update={"mode": mode_name.rsplit(".", 1)[-1].lower()})
        for node in (algorithm, target, mode, mode_value):
            self._consume(node)
        return [spec]

    def _aead(self, rest: str, call: ast.Call) -> list[AlgoSpec] | None:
        cls, _, method = rest.partition(".")
        if cls not in _AEAD_MODES:
            return None
        bits = (
            self._int(_arg(call, 0, "bit_length")) if method == "generate_key"
            else self._key_bits(_arg(call, 0, "key"))
        )  # fmt: skip
        if cls == "AESSIV" and bits:
            bits //= 2  # SIV keys carry two AES keys
        return [AlgoSpec(algorithm="AES", key_size=bits, mode=_AEAD_MODES[cls], usage=_ENC)]

    def _pycryptodome_cipher(self, module: str, call: ast.Call) -> list[AlgoSpec] | None:
        if module not in _SYMMETRIC:
            return None
        bits = self._key_bits(_arg(call, 0, "key"))
        mode_node = _arg(call, 1, "mode")
        mode_value = self._deref(mode_node)
        mode_name = self._resolve(mode_value) or ""
        mode = mode_name.rpartition("MODE_")[2].lower() if "MODE_" in mode_name else None
        if mode:
            self._consume(mode_node)
            self._consume(mode_value)
        return [AlgoSpec(
            algorithm=_SYMMETRIC[module], key_size=bits if module == "AES" else None,
            mode=mode, usage=_ENC,
        )]  # fmt: skip


def _normalise(name: str) -> str:
    return "Crypto" + name[len("Cryptodome"):] if name.split(".")[0] == "Cryptodome" else name


def _arg(call: ast.Call, index: int, *keywords: str) -> ast.expr | None:
    for keyword in call.keywords:
        if keyword.arg in keywords:
            return keyword.value
    if index < len(call.args) and not any(isinstance(a, ast.Starred) for a in call.args):
        return call.args[index]
    return None


def _tls_constant(name: str) -> AlgoSpec | None:
    """Map ssl.PROTOCOL_TLSv1_1, TLSVersion.TLSv1_2, tls.VersionTLS10 ... to a protocol."""
    if m := re.fullmatch(r"(?:PROTOCOL_)?SSLv([23])", name):
        return AlgoSpec(algorithm=f"SSL {m[1]}.0")
    if m := re.fullmatch(r"(?:PROTOCOL_)?TLSv1(?:_([123]))?", name):
        return AlgoSpec(algorithm=f"TLS 1.{m[1] or 0}")
    return None


# --------------------------------------------------------------------------- regex scanner

# Start of a token: not inside a word, but allowing camelCase (getMd5) and snake_case (EVP_md5).
_B = r"(?:(?<![A-Za-z0-9])|(?<=[a-z])(?=[A-Z]))"
_SIZES = r"(512|768|1024|2048|3072|4096|8192)"
_CBC_FAMILY = r"(ecb|cbc|gcm|ctr|ccm|cfb\d*|ofb|xts|siv|ocb|kw)"

_Handler = Callable[[re.Match[str]], list[AlgoSpec]]


def _fixed(algorithm: str, usage: Usage = Usage.UNSPECIFIED, mode: str | None = None) -> _Handler:
    spec = AlgoSpec(algorithm=algorithm, usage=usage, mode=mode)
    return lambda m: [spec]


def _one(spec: AlgoSpec | None) -> list[AlgoSpec]:
    return [spec] if spec else []


def _jca_transformation(m: re.Match[str]) -> list[AlgoSpec]:
    cipher, mode = m[1].upper(), (m[2] or "").lower() or None
    if cipher == "RSA":  # "RSA/ECB/..." is a JCA naming quirk, not ECB mode
        return [AlgoSpec(algorithm="RSA", usage=_ENC)]
    size = re.search(r"(?<=_)\d+", cipher)  # AES_256
    name = {"DESEDE": "3DES", "BLOWFISH": "Blowfish"}.get(cipher, cipher.split("_")[0])
    # Cipher.getInstance("AES") without a mode means ECB in the default JCA provider.
    return [AlgoSpec(algorithm=name, key_size=int(size[0]) if size else None,
                     mode=mode or "ecb", usage=_ENC)]  # fmt: skip


def _aes(m: re.Match[str]) -> list[AlgoSpec]:
    mode = m[2].lower() if m[2] else None
    return [AlgoSpec(algorithm="AES", key_size=int(m[1]) if m[1] else None, mode=mode, usage=_ENC)]


def _jca_signature(m: re.Match[str]) -> list[AlgoSpec]:
    family = {"RSA": "RSA", "ECDSA": "ECDSA", "DSA": "DSA"}[m[2].upper()]
    return [AlgoSpec(algorithm=family, usage=_SIG), *_one(hash_spec(m[1]))]


def _rsa_keygen(m: re.Match[str]) -> list[AlgoSpec]:
    return [AlgoSpec(algorithm="RSA", key_size=int(m[1]), usage=_GEN)]


def _tls_version(m: re.Match[str]) -> list[AlgoSpec]:
    minor = next((g for g in m.groups() if g), "0")
    return [AlgoSpec(algorithm=f"TLS 1.{minor}")]


# Ordered from most to least specific: text claimed by one rule is not matched by later ones.
_RULES: list[tuple[re.Pattern[str], _Handler]] = [
    (re.compile(p), h)
    for p, h in (
        # Post-quantum
        (rf"{_B}(?i:x25519[-_]?mlkem[-_]?768|secp256r1[-_]?mlkem[-_]?768|secp384r1[-_]?mlkem[-_]?1024)",
         lambda m: _one(pqc_spec(m[0]))),
        (rf"{_B}(?i:ml[-_]?kem|ml[-_]?dsa|fn[-_]?dsa)(?:[-_]?(?:512|768|1024|44|65|87))?(?!\d)",
         lambda m: _one(pqc_spec(m[0]))),
        (rf"{_B}(?i:falcon[-_]?(?:512|1024)|slh[-_]?dsa|sphincs)", lambda m: _one(pqc_spec(m[0]))),
        (rf"{_B}(?i:kyber|crystals[-_]kyber)(?:[-_]?(?:512|768|1024))?",
         _fixed("Kyber (pre-standard)", _KEX)),
        (rf"{_B}(?i:dilithium)\d?", _fixed("Dilithium (pre-standard)", _SIG)),
        # Cipher suites
        (r"\bTLS_[A-Z0-9]+(?:_[A-Z0-9]+)*_(?:SHA\d*|MD5|CCM(?:_8)?)\b",
         lambda m: parse_cipher_suite(m[0])),
        (r"(?<![\w-])(?:(?:ECDHE|ECDH|DHE|EDH|ADH|AECDH)-(?:(?:RSA|ECDSA|DSS)-)?|PSK-)?"
         r"(?:(?:AES|CAMELLIA)(?:128|256)(?:-(?:GCM|CCM))?|DES-CBC3?|RC4|CHACHA20)"
         r"-(?:SHA(?:256|384)?|MD5|POLY1305)\b",
         lambda m: parse_cipher_suite(m[0])),
        # JCA / JOSE composite names
        (r"\"(RSA|AES(?:_\d+)?|DESede|DES|Blowfish|RC2|IDEA)/(\w+)/\w+\"", _jca_transformation),
        (r"Cipher\.getInstance\(\s*\"(AES|DESede|DES|Blowfish|RC2|IDEA|RSA)()\"", _jca_transformation),
        (rf"{_B}((?i:sha3?-?\d+|md5|md2))(?i:with)((?i:rsa|ecdsa|dsa))", _jca_signature),
        (r"\b(?:RS|PS|ES|HS)(?:256|384|512)K?\b", lambda m: jose_specs(m[0])),
        # RSA key generation with a literal size
        (rf"(?i:rsa)\.GenerateKey\([^,()]+,\s*{_SIZES}\s*\)", _rsa_keygen),
        (rf"['\"](?i:rsa(?:-pss|-oaep|ssa-pkcs1-v1_5)?)['\"][^;]{{0,160}}?modulusLength['\"]?\s*:\s*{_SIZES}\b",
         _rsa_keygen),
        (rf"\"RSA\"\s*\)[^}}]{{0,200}}?\.initialize\(\s*{_SIZES}\b", _rsa_keygen),
        (rf"(?i:rsa_generate_key(?:_ex)?|set_rsa_keygen_bits|EVP_RSA_gen)\s*\((?:[^,()]+,\s*)?{_SIZES}\b",
         _rsa_keygen),
        (rf"{_B}(?i:rsa)[-_:]?{_SIZES}(?!\d)",
         lambda m: [AlgoSpec(algorithm="RSA", key_size=int(m[1]))]),
        (rf"{_B}(?i:rsa[-_]oaep(?:[-_]\d+)?|rsaes)|(?i:rsa_public_encrypt|rsa_private_decrypt)"
         r"|(?i:rsa)\.(?:EncryptOAEP|DecryptOAEP|EncryptPKCS1v15|DecryptPKCS1v15)"
         r"|crypto\.(?:publicEncrypt|privateDecrypt)", _fixed("RSA", _ENC)),
        # Symmetric
        (rf"{_B}(?i:aes)[-_]?(128|192|256)(?:[-_/]?(?i:{_CBC_FAMILY}))?(?![a-z0-9])", _aes),
        (rf"{_B}(?i:aes)()[-_/](?i:{_CBC_FAMILY})(?![a-z0-9])", _aes),
        (r"AES_set_(?:en|de)crypt_key\([^,()]+,\s*(128|192|256)()", _aes),
        (rf"{_B}(?i:chacha20[-_]?(?:ietf[-_]?)?poly1305)",
         _fixed("ChaCha20-Poly1305", _ENC)),
        (rf"{_B}(?i:3des|triple[-_]?des|desede|des[-_]ede3?|des[-_]cbc3)(?i:[-_]cbc)?(?![a-z])",
         _fixed("3DES", _ENC)),
        (rf"{_B}(?i:des[-_](?:ecb|cbc|cfb|ofb))|crypto/des\b|\bdes\.NewCipher|CryptoJS\.DES|\"DES\"",
         _fixed("DES", _ENC)),
        (rf"{_B}(?i:rc4|arcfour)(?![a-z0-9])", _fixed("RC4", _ENC)),
        (rf"{_B}(?i:blowfish)|{_B}(?i:bf-cbc)", _fixed("Blowfish", _ENC)),
        # Quoted or prefixed only: a bare "rc2" is usually a release candidate.
        (r"[\"'](?:RC2|ARC2)[\"']|\bEVP_rc2\w*|(?<![\w.-])rc2-(?:40-|64-)?(?:cbc|ecb|cfb|ofb)\b",
         _fixed("RC2", _ENC)),
        (r"[\"']IDEA[\"']|\bEVP_idea\w*|(?<![\w.-])idea-(?:cbc|ecb|cfb|ofb)\b", _fixed("IDEA", _ENC)),
        (r"CryptoJS\.AES|\baes\.NewCipher|\bcrypto/aes\b|\"AES\"", _fixed("AES", _ENC)),
        (r"(?<![A-Za-z0-9])(?:MODE_)?ECB(?![A-Za-z0-9])|\bmode\.ECB|NewECB(?:En|De)crypter|(?<=[\"'])ecb(?=[\"'])",
         _fixed("Block cipher", _ENC, "ecb")),
        # Elliptic curve / finite field
        (rf"{_B}(?i:ecdsa)(?![a-z])", _fixed("ECDSA", _SIG)),
        (rf"{_B}(?i:ecdhe?)(?![a-z]|_curve)", _fixed("ECDH", _KEX)),
        (rf"{_B}(?i:x25519|curve25519|x448|ed25519|ed448)(?!\d)", lambda m: [curve_spec(m[0])]),
        (rf"{_B}(?i:secp(?:192|224|256|384|521)[rk]1|prime(?:192|256)v1|brainpoolp\d{{3}}r1)",
         lambda m: [curve_spec(m[0])]),
        (r"elliptic\.(P(?:224|256|384|521))\b|[\"'](P-(?:224|256|384|521))[\"']",
         lambda m: [curve_spec(m[1] or m[2])]),
        (r"(?<![A-Za-z0-9-])DHE?(?![A-Za-z0-9-])|(?i:diffie[-_ ]?hellman)|\bffdhe\d+\b|\bDH_generate_\w+"
         r"|(?i:dhparams?)\b", _fixed("DH", _KEX)),
        (r"(?<![A-Za-z0-9-])DSA(?![A-Za-z0-9])|\bcrypto/dsa\b|\bdsa\.GenerateKey|\bssh-dss\b"
         r"|(?<=[\"'])dsa(?=[\"'])", _fixed("DSA", _SIG)),
        (rf"{_B}(?:RSA|rsa|Rsa)(?![a-z])", _fixed("RSA")),
        # Hashes
        (rf"{_B}(?i:md[245])(?!\d)", lambda m: _one(hash_spec(m[0]))),
        (rf"{_B}(?i:sha3[-_](?:224|256|384|512))(?!\d)", lambda m: _one(hash_spec(m[0]))),
        (rf"{_B}(?i:sha[-_]?(?:1|224|256|384|512))(?!\d)", lambda m: _one(hash_spec(m[0]))),
        (r"getInstance\(\s*\"SHA\"", _fixed("SHA-1", Usage.HASH)),
        # Protocol versions
        (r"\bSSLv([23])(?!\d)", lambda m: [AlgoSpec(algorithm=f"SSL {m[1]}.0")]),
        (r"\bTLSv1(?:[._]([0-3]))?(?![\d._])|\bVersionTLS1([0-3])\b|\bTLS1(?:_([1-3]))?_VERSION\b"
         r"|\bTLSv1_([0-3])_(?:client|server)?_?method\b", _tls_version),
    )
]  # fmt: skip

# "!MD5" in a cipher string and "-TLSv1" in SSLProtocol switch the algorithm off.
_EXCLUDED = re.compile(
    r"(?<=[:\s\"',])![A-Za-z][\w+-]*(?=[:;\"'\s,]|$)|(?<=\s)-(?:SSL|TLS)v[\d.]+"
)
_EMBEDDED_KEY = re.compile(
    r"-----BEGIN ((?:[A-Z]+ )?PRIVATE KEY)-----(?:\\r|\\n|[\s\"'+`])*(?:[A-Za-z0-9+/=]{16}|Proc-Type)"
)
_KEY_PATH_QUOTED = re.compile(
    r"[\"'`]([^\"'`\s]*[\w)}]\.(?:pem|crt|cer|key|p12|pfx|jks))[\"'`](?!\s*:)", re.IGNORECASE
)
# Lengths are bounded so that long lines of "a:a:a:" do not take quadratic time.
_KEY_PATH_BARE = re.compile(
    r"(?:[=:]\s{0,8}|\s)((?:[\w.$@{}:-]{0,100}[/\\]){0,20}[\w.-]{1,100}\.(?:pem|crt|cer|key|p12|pfx|jks))(?=[\s;,#]|$)",
    re.IGNORECASE,
)
# An unterminated comment runs to the end of the file; retrying it would take quadratic time.
_C_COMMENTS = re.compile(
    r"(?P<keep>\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'|`(?:\\.|[^`\\])*`)|//[^\n]*|/\*.*?(?:\*/|\Z)",
    re.DOTALL,
)
_CONFIG_COMMENTS = re.compile(r"^[ \t]*[#;][^\n]*|<!--.*?(?:-->|\Z)|(?<=</)[\w:.-]+(?=>)", re.DOTALL | re.MULTILINE)


# Prose that names an algorithm (translations, error messages, quiz answers) is not use of it.
_STRING = re.compile(r"\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'|`(?:\\.|[^`\\])*`")
_BARE_VALUE = re.compile(r"^[ \t]*(?:-[ \t]+)?[\w.\-]+[ \t]*[=:][ \t]*([^\"'\s][^\n]*)$", re.MULTILINE)
_ELEMENT_TEXT = re.compile(r">([^<>]+)<")
_WORD = re.compile(r"(?<![\w-])[^\W\d_]{2,}(?![\w-])")
_FUNCTION_WORDS = frozenset(
    "the an is are was be been to of and or not for with by on it its this that your you must "
    "should can cannot could will from has have only does when what which how because".split()
)
# Shell commands, SQL and code can be wordy too, but they do use what they name.
_NOT_PROSE = re.compile(
    r"\s--?[A-Za-z]|[$|{}]|;\s|=>|&&|\b(?:SELECT|INSERT|UPDATE|ALTER|CREATE|DELETE)\b"
)
_CHECKSUM = re.compile(
    r"\b(?i:sha-?(?:1|256|384|512)|md5)\b[\"']?\s*[:=>-]\s*[\"']?"
    r"(?:[0-9a-fA-F]{32,}|[A-Za-z0-9+/]{27,}={0,2})(?![A-Za-z0-9+/=])"
)


def _is_prose(text: str) -> bool:
    if _NOT_PROSE.search(text):
        return False
    words = [word.lower() for word in _WORD.findall(text)]
    # Six words covers languages other than English.
    return len(words) >= 6 or (len(words) >= 3 and not _FUNCTION_WORDS.isdisjoint(words))


def _mention_test(text: str, *, is_config: bool) -> Callable[[int, int], bool]:
    """Return a test for whether the text at (start, end) only mentions an algorithm."""
    values = [match.span() for match in _STRING.finditer(text)]
    if is_config:
        for pattern in (_BARE_VALUE, _ELEMENT_TEXT):
            values += [match.span(1) for match in pattern.finditer(text) if match[1].strip()]
    prose = [span for span in values if _is_prose(text[span[0] : span[1]])]
    # In a translation or quiz file even a bare "RSA-4096" is content rather than a setting. JSON
    # keys count as values here, so half of the values being prose means nearly all of them are.
    if is_config and len(prose) >= 5:
        keys = sum(1 for _ in re.finditer(r"\"\s*:", text))
        if len(prose) * 2 >= len(values) - keys:
            return lambda start, end: True
    spans = sorted(prose + [match.span() for match in _CHECKSUM.finditer(text)])
    starts = [span[0] for span in spans]
    reach: list[int] = []  # furthest end among the spans so far, as spans can overlap
    for _, end in spans:
        reach.append(max(end, reach[-1] if reach else 0))

    def mentioned(start: int, end: int) -> bool:
        index = bisect_right(starts, start) - 1
        # A call such as MD5(...) inside a string is code (often SQL), whatever surrounds it.
        return index >= 0 and end <= reach[index] and text[end : end + 1] != "("

    return mentioned


def _blank(match: re.Match[str]) -> str:
    """Replace a match by spaces, keeping line breaks so offsets stay valid."""
    if match.groupdict().get("keep"):
        return match[0]
    return re.sub(r"[^\n]", " ", match[0])


def _regex_specs(text: str) -> list[tuple[int, AlgoSpec, str]]:
    """Return (offset, spec, matched text) for every algorithm mentioned in ``text``."""
    text = _EXCLUDED.sub(_blank, text)
    claimed = bytearray(len(text))
    hits: list[tuple[int, AlgoSpec, str]] = []
    for pattern, handler in _RULES:
        for match in pattern.finditer(text):
            start, end = match.span()
            if any(claimed[start:end]):
                continue
            specs = handler(match)
            if specs:
                claimed[start:end] = b"\x01" * (end - start)
                hits.extend((start, spec, match[0]) for spec in specs)
    return sorted(hits, key=lambda hit: hit[0])


def scan_text(text: str, location: str, *, is_config: bool) -> list[Finding]:
    """Scan non-Python source or configuration text."""
    comments = _CONFIG_COMMENTS if is_config else _C_COMMENTS
    text = comments.sub(_blank, text)
    line_of = _line_lookup(text)
    mentioned = _mention_test(text, is_config=is_config)
    findings: list[Finding] = []
    seen: set[tuple[int, AlgoSpec, bool]] = set()
    for offset, spec, matched in _regex_specs(text):
        line = line_of(offset)
        mention = mentioned(offset, offset + len(matched))
        if (line, spec, mention) in seen:
            continue
        seen.add((line, spec, mention))
        protocol = spec.algorithm.startswith(("TLS", "SSL"))
        findings.append(
            Finding(
                asset_type=AssetType.PROTOCOL if protocol else AssetType.ALGORITHM,
                detector=Detector.REGEX,
                location=location,
                line=line,
                spec=spec,
                symbol=" ".join(matched.split())[:80],
                mention=mention,
            )
        )
    findings += _embedded_keys(text, location, line_of)
    findings += _key_paths(text, location, line_of, bare=is_config)
    return findings


def _line_lookup(text: str) -> Callable[[int], int]:
    starts = [0, *(m.end() for m in re.finditer(r"\n", text))]
    return lambda offset: bisect_right(starts, offset)


def _embedded_keys(text: str, location: str, line_of: Callable[[int], int]) -> list[Finding]:
    findings = []
    for match in _EMBEDDED_KEY.finditer(text):
        end = text.find(f"-----END {match[1]}-----", match.end())
        body = text[match.start() : end] + f"-----END {match[1]}-----" if end != -1 else match[0]
        body = re.sub(r"[\"'`]\s*\+?\s*[\"'`]", "", body)
        body = body.replace("\\r", "").replace("\\n", "\n")
        spec, note = describe_private_pem(body.encode("utf-8"), match[1])
        findings.append(
            _key_finding(location, line_of(match.start()), spec, Detector.REGEX,
                         "private key embedded in source" + (f" ({note})" if note else ""))
        )  # fmt: skip
    return findings


def _key_paths(
    text: str, location: str, line_of: Callable[[int], int], *, bare: bool
) -> list[Finding]:
    hits = {m.start(1): m[1] for m in _KEY_PATH_QUOTED.finditer(text)}
    if bare:
        hits |= {m.start(1): m[1] for m in _KEY_PATH_BARE.finditer(text)}
    return [
        Finding(
            asset_type=AssetType.KEY_MATERIAL,
            detector=Detector.REGEX,
            location=location,
            line=line_of(offset),
            spec=AlgoSpec(algorithm="Key/certificate file reference"),
            context=f"references {path[:120]}",
        )
        for offset, path in sorted(hits.items())
    ]


# --------------------------------------------------------------------------- key files


def _key_finding(
    location: str, line: int | None, spec: AlgoSpec, detector: Detector, context: str | None
) -> Finding:
    return Finding(
        asset_type=AssetType.KEY_MATERIAL, detector=detector, location=location, line=line,
        spec=spec, context=context, private_key=True,
    )  # fmt: skip


def scan_key_file(data: bytes, location: str, result: ScanResult) -> None:
    """Inspect a PEM or DER file containing certificates and/or keys."""
    blocks = list(PEM_BLOCK.finditer(data))
    if not blocks:
        _scan_der(data, location, result)
        return
    for block in blocks:
        label = block["label"].decode("ascii")
        line = data.count(b"\n", 0, block.start()) + 1
        if label in {"CERTIFICATE", "X509 CERTIFICATE", "TRUSTED CERTIFICATE"}:
            try:
                info = load_certificate(block[0])
            except PARSE_ERRORS as exc:
                result.warnings.append(f"{location}:{line}: unreadable certificate ({exc})")
                continue
            result.findings.append(
                Finding(
                    asset_type=AssetType.CERTIFICATE, detector=Detector.FILE, location=location,
                    line=line, spec=info.public_key, certificate=info,
                )
            )  # fmt: skip
        elif label.endswith("PRIVATE KEY"):
            spec, note = describe_private_pem(block[0], label)
            result.findings.append(_key_finding(location, line, spec, Detector.FILE, note))
        elif label.endswith("PUBLIC KEY"):
            try:
                spec = describe_key(serialization.load_pem_public_key(block[0]))
            except PARSE_ERRORS as exc:
                result.warnings.append(f"{location}:{line}: unreadable public key ({exc})")
                continue
            result.findings.append(
                Finding(
                    asset_type=AssetType.KEY_MATERIAL, detector=Detector.FILE, location=location,
                    line=line, spec=spec, context="public key",
                )
            )  # fmt: skip


def _scan_der(data: bytes, location: str, result: ScanResult) -> None:
    try:
        info = load_certificate(data, der=True)
        result.findings.append(
            Finding(
                asset_type=AssetType.CERTIFICATE, detector=Detector.FILE, location=location,
                spec=info.public_key, certificate=info,
            )
        )  # fmt: skip
        return
    except PARSE_ERRORS:
        pass
    try:
        spec = describe_key(serialization.load_der_private_key(data, password=None))
        result.findings.append(_key_finding(location, None, spec, Detector.FILE, None))
    except PARSE_ERRORS:
        result.warnings.append(f"{location}: not a readable PEM/DER certificate or key")


# --------------------------------------------------------------------------- entry points


def scan_python(data: bytes, location: str, result: ScanResult) -> None:
    text = _decode(data)
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")  # e.g. invalid escape sequences in scanned code
            tree = ast.parse(data)
        if _MENTIONS_LIBRARY.search(data):
            _PythonAnalyzer(tree, location, result).run()
    except (SyntaxError, ValueError, RecursionError, MemoryError) as exc:
        reason = exc.msg if isinstance(exc, SyntaxError) else type(exc).__name__
        result.warnings.append(f"{location}: not valid Python 3 ({reason}); used regex scan")
        result.findings += scan_text(text, location, is_config=True)
        return
    line_of = _line_lookup(text)
    result.findings += _embedded_keys(text, location, line_of)
    result.findings += _key_paths(text, location, line_of, bare=False)


def _scan_file(path: Path, location: str, result: ScanResult) -> None:
    name, ext = path.name.lower(), path.suffix.lower()
    is_config = ext in CONFIG_EXT or name in CONFIG_NAMES or name.startswith(".env")
    is_key = ext in KEY_EXT or name in KEY_NAMES
    if ext in KEYSTORE_EXT:
        result.files_scanned += 1
        result.findings.append(
            Finding(
                asset_type=AssetType.KEY_MATERIAL, detector=Detector.FILE, location=location,
                spec=AlgoSpec(algorithm="Keystore"), context="password-protected keystore",
            )
        )  # fmt: skip
        return
    if not (is_config or is_key or ext in PYTHON_EXT or ext in CODE_EXT):
        return
    if path.is_symlink() or not path.is_file():
        return
    if path.stat().st_size > MAX_FILE_BYTES:
        result.warnings.append(f"{location}: skipped, larger than {MAX_FILE_BYTES // 1024} KiB")
        return
    data = path.read_bytes()
    result.files_scanned += 1
    if is_key:
        scan_key_file(data, location, result)
    elif ext in PYTHON_EXT:
        scan_python(data, location, result)
    else:
        text = _decode(data)
        if ext == ".json" and '"bomFormat"' in text[:2000]:
            return  # an SBOM/CBOM, possibly our own output
        result.findings += scan_text(text, location, is_config=is_config)


def scan_path(target: Path, *, use_gitignore: bool = True) -> ScanResult:
    """Scan a directory (or a single file). Unreadable files become warnings."""
    root = target.resolve()
    result = ScanResult(targets=[str(target)])
    for path in iter_files(root, result, use_gitignore=use_gitignore):
        location = path.name if root.is_file() else path.relative_to(root).as_posix()
        try:
            _scan_file(path, location, result)
        except OSError as exc:
            result.warnings.append(f"{location}: {exc.strerror or exc}")
    return result
