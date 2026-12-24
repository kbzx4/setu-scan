"""Read CycloneDX CBOMs made by other tools, such as cdxgen and CBOMkit."""

from __future__ import annotations

import json
import re
from collections import deque
from collections.abc import Iterator
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from setu_scan.algorithms import (
    curve_spec, find_curve, hash_spec, jose_specs, normalize_hash, parse_cipher_suite, pqc_spec,
)  # fmt: skip
from setu_scan.models import (
    AlgoSpec, AssetType, CertificateInfo, Detector, Finding, ScanResult, Usage,
)  # fmt: skip

Json = dict[str, Any]
Place = tuple[str, int | None]


class CbomError(ValueError):
    """The file is not a CycloneDX JSON document."""


# --------------------------------------------------------------------------- untrusted JSON access


def _dict(value: object) -> Json:
    return value if isinstance(value, dict) else {}


def _dicts(value: object) -> list[Json]:
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


def _text(value: object) -> str:
    """A printable string of sane length: control characters could otherwise reach the terminal."""
    if not isinstance(value, str):
        return ""
    return "".join(c if c.isprintable() else " " for c in value[:1000]).strip()


def _strings(value: object) -> list[str]:
    return [_text(item) for item in value if item] if isinstance(value, list) else []


def _properties(component: Json, name: str) -> list[str]:
    return [_text(p.get("value")) for p in _dicts(component.get("properties")) if p.get("name") == name]


# --------------------------------------------------------------------------- algorithm names

# Start of a token, allowing camelCase as in sha256WithRSAEncryption.
_B = r"(?:(?<![A-Za-z0-9])|(?<=[a-z])(?=[A-Z])|(?<=with)|(?<=WITH))"
_E = r"(?:(?![a-z])|(?=with))"
_HASH = re.compile(
    r"SHA[-_]?512[-_/](?:224|256)(?!\d)|SHA[-_]?3?[-_]?(?:224|256|384|512)(?!\d)"
    r"|SHA[-_]?2[-_]?(?:224|256|384|512)(?!\d)|SHAKE[-_]?(?:128|256)|SHA[-_]?1(?!\d)"
    r"|SHA(?![-_A-Z0-9])|MD[245](?!\d)|BLAKE[-_]?(?:2[BS]|3)|RIPEMD(?:[-_]?160)?",
    re.IGNORECASE,
)
_CIPHERS = [
    (re.compile(rf"{_B}(?i:{pattern}){_E}"), name)
    for pattern, name in (
        (r"x?chacha20[-_ ]?(?:ietf[-_ ]?)?poly1305", "ChaCha20-Poly1305"),
        ("x?chacha20", "ChaCha20"), ("x?salsa20", "Salsa20"),
        (r"3[-_]?des|triple[-_ ]?des|tdes|tdea|des[-_]?ede3?", "3DES"), ("des", "DES"),
        ("blowfish|bf(?![a-z])", "Blowfish"), ("a?rc4|arcfour", "RC4"), ("a?rc2", "RC2"),
        ("cast[-_]?(?:5|128)", "CAST5"), ("idea", "IDEA"), ("camellia", "Camellia"),
        ("aria", "ARIA"), ("twofish", "Twofish"), ("sm4", "SM4"), ("aes|rijndael", "AES"),
    )
]  # fmt: skip
_ASYMMETRIC = [
    (re.compile(rf"{_B}(?i:{pattern}){_E}"), name)
    for pattern, name in (
        ("ecdsa", "ECDSA"), ("ecdhe?|ecmqv", "ECDH"), ("eddsa", "EdDSA"), ("elgamal", "ElGamal"),
        ("rsa(?:es|ssa)?", "RSA"), ("dsa|dss", "DSA"),
        # Not the start of a longer word: "ECB" is not elliptic-curve cryptography.
        (r"(?:ff)?dhe?(?![a-z])|diffie[-_ ]?hellman", "DH"),
        ("ecc?(?![a-z])|ecies|ecpublickey", "ECC"),
    )
]  # fmt: skip
_MODE = re.compile(
    r"(?<![a-z])(ecb|cbc|gcm[-_]siv|gcm|ctr|ccm|cfb\d*|ofb|xts|siv|ocb|kwp?)(?![a-z])", re.IGNORECASE
)
_SIZED_CIPHERS = {"AES", "Camellia", "ARIA"}
_STREAM_CIPHERS = {"ChaCha20-Poly1305", "ChaCha20", "Salsa20", "RC4"}
_SIZED_KEYS = {"RSA", "DSA", "DH", "ElGamal"}
_ONLY_USAGE = {
    "ECDSA": Usage.SIGNATURE, "EdDSA": Usage.SIGNATURE, "DSA": Usage.SIGNATURE,
    "ECDH": Usage.KEY_EXCHANGE, "DH": Usage.KEY_EXCHANGE,
}  # fmt: skip


def _usage(name: str, props: Json) -> Usage:
    functions = set(_strings(props.get("cryptoFunctions")))
    primitive = _text(props.get("primitive"))
    if primitive == "mac" or re.search(r"hmac|cmac", name, re.IGNORECASE):
        return Usage.MAC
    if re.search(r"oaep|rsaes|rsa/ecb", name, re.IGNORECASE):
        return Usage.ENCRYPTION
    if primitive == "signature":
        return Usage.SIGNATURE
    # "pke" alone is not evidence of encryption: CBOMkit uses it for EC key generation.
    for usage, names in (
        (Usage.ENCRYPTION, {"encrypt", "decrypt"}), (Usage.SIGNATURE, {"sign", "verify"}),
        (Usage.KEY_EXCHANGE, {"encapsulate", "decapsulate"}), (Usage.KEY_GENERATION, {"keygen"}),
    ):  # fmt: skip
        if functions & names:
            return usage
    return Usage.KEY_EXCHANGE if primitive in {"key-agree", "kem"} else Usage.UNSPECIFIED


def _number(pattern: str, *texts: str, minimum: int = 0) -> int | None:
    for text in texts:
        for match in re.finditer(pattern, text, re.IGNORECASE):
            if int(match[1]) >= minimum:
                return int(match[1])
    return None


def _named_specs(name: str, props: Json) -> list[AlgoSpec]:
    """Every algorithm that ``name`` spells out, for example RSA and SHA-256 in SHA256-RSA."""
    parameter = _text(props.get("parameterSetIdentifier"))
    if pqc := pqc_spec(f"{name}-{parameter}"):
        return [pqc]
    if re.search("kyber", name, re.IGNORECASE):
        return [AlgoSpec(algorithm="Kyber (pre-standard)", usage=Usage.KEY_EXCHANGE)]
    if re.search("dilithium", name, re.IGNORECASE):
        return [AlgoSpec(algorithm="Dilithium (pre-standard)", usage=Usage.SIGNATURE)]
    if name.startswith("TLS_"):
        return parse_cipher_suite(name)
    if jose := jose_specs(name):
        return jose

    usage = _usage(name, props)
    digests = dict.fromkeys(filter(None, map(normalize_hash, _HASH.findall(name))))
    rest = _HASH.sub(" ", name)
    specs: list[AlgoSpec] = []

    curve = find_curve(rest) or _text(props.get("curve"))
    curve = curve or _text(props.get("ellipticCurve")).rpartition("/")[2]
    family = next((label for pattern, label in _ASYMMETRIC if pattern.search(rest)), None)
    if usage is Usage.UNSPECIFIED and family:
        usage = _ONLY_USAGE.get(family, Usage.SIGNATURE if digests else usage)
    if family in _SIZED_KEYS:
        # Smaller numbers are digest sizes or group numbers, not key sizes.
        size = _number(r"(\d{3,5})", rest, parameter, minimum=512)
        specs.append(AlgoSpec(algorithm=family, key_size=size, usage=usage))
    elif curve:
        specs.append(curve_spec(curve, family or "ECC", usage))
    elif family:
        specs.append(AlgoSpec(algorithm=family, usage=usage))

    cipher = next((label for pattern, label in _CIPHERS if pattern.search(rest)), None)
    if cipher:
        mode = _MODE.search(rest) or _MODE.fullmatch(_text(props.get("mode")))
        size = None
        if cipher in _SIZED_CIPHERS:
            size = _number(r"(?<!\d)(\d{2,3})(?!\d)", rest, parameter)
        specs.append(
            AlgoSpec(
                algorithm=cipher, key_size=size,
                mode=mode[1].lower().replace("_", "-") if mode and cipher not in _STREAM_CIPHERS
                else None,
                usage=Usage.MAC if usage is Usage.MAC else Usage.ENCRYPTION,
            )
        )  # fmt: skip

    if not re.search("oaep|mgf1", name, re.IGNORECASE):  # not a use of the hash on its own
        digest_usage = Usage.MAC if usage is Usage.MAC else Usage.HASH
        specs += [spec for digest in digests if (spec := hash_spec(digest, digest_usage))]
    return specs


def algorithm_specs(name: str, props: Json) -> list[AlgoSpec]:
    """Translate a CycloneDX algorithm. An unknown one keeps its name, so it goes to REVIEW."""
    family = _text(props.get("algorithmFamily"))
    parameter = _text(props.get("parameterSetIdentifier"))
    # "SHA-2" only becomes specific together with its parameter set.
    for candidate in (name, f"{name}-{parameter}", f"{family}-{parameter}", family):
        if specs := _named_specs(candidate, props):
            return specs
    return [AlgoSpec(algorithm=name or "Unnamed algorithm", usage=_usage(name, props))]


# --------------------------------------------------------------------------- document reader

# Nothing here has to migrate, so listing it would only add noise.
_NO_MIGRATION = re.compile(r"PRNG|CSPRNG|SecureRandom|MGF1", re.IGNORECASE)
_NOT_KEYS = {
    "ciphertext", "signature", "digest", "initialization-vector", "nonce", "seed", "salt", "tag",
    "shared-secret", "additional-data", "password", "credential", "token",
}  # fmt: skip


def _split_place(value: str) -> Place:
    """Split ``path:line:column`` or ``path#line``."""
    if m := re.fullmatch(r"(.+?)(?::(\d+)(?::\d+)?|#(\d+))", value):
        return m[1], int(m[2] or m[3]) or None
    return value, None


def _date(value: object) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(_text(value))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _made_by(document: Json) -> str:
    tools = _dict(document.get("metadata")).get("tools")
    entries = _dicts(tools)  # the form used before CycloneDX 1.5
    entries += _dicts(_dict(tools).get("components")) + _dicts(_dict(tools).get("services"))
    entries.sort(key=lambda e: not re.search("cdxgen|cbom|setu-scan", _text(e.get("name"))))
    if not entries or not _text(entries[0].get("name")):
        return "an unnamed tool"
    return f"{_text(entries[0]['name'])} {_text(entries[0].get('version'))}".strip()


class _Reader:
    def __init__(self, document: Json, file: str, prefix: str) -> None:
        self.file = file
        self.prefix = prefix
        self.own_output = _made_by(document).startswith("setu-scan")
        self.result = ScanResult()
        self.components = list(self._walk(document))
        self.by_ref = {_text(c.get("bom-ref")): c for c in self.components}
        self.depends = {
            _text(d.get("ref")): _strings(d.get("dependsOn"))
            for d in _dicts(document.get("dependencies"))
        }
        self.covered: set[tuple[str, Place]] = set()
        self.left_out: dict[str, None] = {}

    @staticmethod
    def _walk(document: Json) -> Iterator[Json]:
        pending = deque(_dicts(document.get("components")))
        while pending:
            component = pending.popleft()
            pending += _dicts(component.get("components"))
            if component.get("type") == "cryptographic-asset" or "cryptoProperties" in component:
                yield component

    def run(self) -> ScanResult:
        # Certificates and key files come first. Their algorithms are also listed as components of
        # their own, and counting those again would skew the score.
        order = {"certificate": 0, "related-crypto-material": 1}
        kinds = [(self._crypto(c).get("assetType"), c) for c in self.components]
        for kind, component in sorted(kinds, key=lambda k: order.get(str(k[0]), 2)):
            if kind == "certificate":
                self._certificate(component)
            elif kind == "related-crypto-material":
                self._material(component)
            elif kind == "protocol":
                self._protocol(component)
            else:
                self._algorithm(component)
        if self.left_out:
            names = ", ".join(self.left_out)
            self.result.warnings.append(
                f"{self.file}: left out entries that need no quantum migration ({names})"
            )
        unique = {(f.asset_type, f.label, f.spec.usage, f.where): f for f in self.result.findings}
        self.result.findings = list(unique.values())
        return self.result

    # ----- lookups

    @staticmethod
    def _crypto(component: Json, section: str = "") -> Json:
        crypto = _dict(component.get("cryptoProperties"))
        return _dict(crypto.get(section)) if section else crypto

    def _places(self, component: Json) -> list[Place]:
        found: dict[Place, None] = {}
        for item in _dicts(_dict(component.get("evidence")).get("occurrences")):
            location, line = _text(item.get("location")), item.get("line")
            if location:
                known = isinstance(line, int) and not isinstance(line, bool) and line > 0
                found[(location, line) if known else _split_place(location)] = None
        for value in _properties(component, "cdx:crypto:sourceLocation"):
            if value:
                found[_split_place(value)] = None
        places = dict.fromkeys((path.replace("\\", "/"), line) for path, line in found)
        with_line = {path for path, line in places if line}
        kept = [(path, line) for path, line in places if line or path not in with_line]
        return kept or [(self.file, None)]

    def _related(self, section: Json, kind: str, *deprecated: str) -> str:
        """The reference of ``kind``, from CycloneDX 1.7 related assets or a 1.6 field."""
        for asset in _dicts(section.get("relatedCryptographicAssets")):
            if _text(asset.get("type")).lower().replace("-", "") == kind and asset.get("ref"):
                return _text(asset["ref"])
        return next((_text(section[key]) for key in deprecated if section.get(key)), "")

    def _specs(self, ref: str) -> list[AlgoSpec]:
        """The algorithms behind a reference to an algorithm or to a key."""
        component = self.by_ref.get(ref)
        if component is None:
            return []
        material = self._crypto(component, "relatedCryptoMaterialProperties")
        if material:
            target = self._related(material, "algorithm", "algorithmRef")
            component = self.by_ref.get(target)
            if component is None:
                return []
        specs = algorithm_specs(
            _text(component.get("name")), self._crypto(component, "algorithmProperties")
        )
        size = material.get("size")
        if isinstance(size, int) and specs[0].key_size is None and not specs[0].curve:
            if specs[0].algorithm in _SIZED_CIPHERS | _SIZED_KEYS:
                specs[0] = specs[0].model_copy(update={"key_size": size})
        return specs

    def _cover(self, places: list[Place], *refs: str) -> None:
        """Mark everything a certificate or key is made of as already reported there."""
        pending, seen = [ref for ref in refs if ref], set[str]()
        while pending:
            ref = pending.pop()
            if ref in seen:
                continue
            seen.add(ref)
            self.covered.update((ref, place) for place in places)
            pending += self.depends.get(ref, [])
            material = self._crypto(self.by_ref.get(ref, {}), "relatedCryptoMaterialProperties")
            if target := self._related(material, "algorithm", "algorithmRef"):
                pending.append(target)

    def _add(self, component: Json, kind: AssetType, spec: AlgoSpec, **extra: Any) -> None:
        ref = _text(component.get("bom-ref"))
        for place in self._places(component):
            if (ref, place) in self.covered:
                continue
            self.result.findings.append(
                Finding(
                    asset_type=kind, detector=Detector.CBOM, spec=spec, line=place[1],
                    location=self.prefix + place[0], **extra,
                )
            )  # fmt: skip

    # ----- asset types

    def _algorithm(self, component: Json) -> None:
        name = _text(component.get("name"))
        if _NO_MIGRATION.fullmatch(name):
            self.left_out[name] = None
            return
        for spec in algorithm_specs(name, self._crypto(component, "algorithmProperties")):
            self._add(component, AssetType.ALGORITHM, spec)

    def _protocol(self, component: Json) -> None:
        props = self._crypto(component, "protocolProperties")
        kind, version = _text(props.get("type")).lower(), _text(props.get("version"))
        if kind and kind != "tls":
            name = f"{kind.upper()} {version}".strip()
            self._add(component, AssetType.PROTOCOL, AlgoSpec(algorithm=name))
            return
        # cdxgen puts the lowest version in the standard field and all of them in a property.
        stated = _properties(component, "cdx:crypto:tls:configuredVersions") or [version]
        versions = re.findall(r"(ssl)?[a-z ]*(\d)(?:[._](\d))?", ",".join(stated), re.IGNORECASE)
        names = [
            f"{'SSL' if ssl or major in '23' else 'TLS'} {major}.{minor or 0}"
            for ssl, major, minor in versions
        ]
        for name in names or ["TLS (version not stated)"]:
            self._add(component, AssetType.PROTOCOL, AlgoSpec(algorithm=name))
        for suite in _dicts(props.get("cipherSuites")):
            if not any(ref in self.by_ref for ref in _strings(suite.get("algorithms"))):
                for spec in parse_cipher_suite(_text(suite.get("name"))):
                    self._add(component, AssetType.ALGORITHM, spec)

    def _material(self, component: Json) -> None:
        props = self._crypto(component, "relatedCryptoMaterialProperties")
        kind = _text(props.get("type")) or "unknown"
        if kind in _NOT_KEYS:
            self.left_out[kind] = None
            return
        ref = _text(component.get("bom-ref"))
        target = self._related(props, "algorithm", "algorithmRef")
        specs = self._specs(ref)
        spec = specs[0] if specs else None
        # Scanners also list keys that the code generates or receives. Only a key that was read
        # from a file has an encoding.
        stored = bool(_text(props.get("format"))) or self.own_output
        if kind == "private-key" and stored:
            self._add(component, AssetType.KEY_MATERIAL, spec or AlgoSpec(algorithm="Unknown"),
                      private_key=True)  # fmt: skip
            self._cover(self._places(component), target)
        elif kind == "public-key" and stored and spec:
            self._add(component, AssetType.KEY_MATERIAL, spec, context="public key")
            self._cover(self._places(component), target)
        elif spec is None:
            self._add(component, AssetType.KEY_MATERIAL, AlgoSpec(algorithm="Key, algorithm not stated"))
        elif spec not in self._specs(target):  # the key states a size that its algorithm does not
            self._add(component, AssetType.ALGORITHM, spec.model_copy(update={"mode": None}))

    def _certificate(self, component: Json) -> None:
        props = self._crypto(component, "certificateProperties")
        key_ref = self._related(props, "publickey", "subjectPublicKeyRef")
        signature_ref = self._related(props, "algorithm", "signatureAlgorithmRef")
        key = next(iter(self._specs(key_ref)), AlgoSpec(algorithm="Unknown"))
        signature = self._specs(signature_ref)
        is_ca = self._is_ca(component, props)
        subject = _text(props.get("subjectName")) or _text(component.get("name")) or "(no subject)"
        if is_ca is None and key.curve == "secp256r1":
            self.result.warnings.append(
                f"{self.file}: does not say whether the P-256 certificate {subject} is a CA; if it "
                "is a public one, browsers stop trusting it on 15 Mar 2027"
            )
        info = CertificateInfo(
            subject=subject,
            issuer=_text(props.get("issuerName")) or "(no issuer)",
            not_before=_date(props.get("notValidBefore")),
            not_after=_date(props.get("notValidAfter")),
            public_key=key,
            signature_algorithm=_text(self.by_ref.get(signature_ref, {}).get("name")) or "unknown",
            signature_key_algorithm=signature[0].algorithm if signature else "Unknown",
            signature_hash=next((s.algorithm for s in signature if s.usage is Usage.HASH), None),
            fingerprint_sha256="",
            is_ca=bool(is_ca),
        )
        self._add(component, AssetType.CERTIFICATE, key, certificate=info)
        self._cover(self._places(component), key_ref, signature_ref)

    @staticmethod
    def _is_ca(component: Json, props: Json) -> bool | None:
        for extension in _dicts(props.get("certificateExtensions")):
            names = (extension.get("commonExtensionName"), extension.get("customExtensionName"))
            if any(_text(n).lower() in {"basicconstraints", "2.5.29.19"} for n in names):
                values = (extension.get("commonExtensionValue"), extension.get("customExtensionValue"))
                return any(re.search(r"ca\s*[:=]\s*true", _text(v), re.IGNORECASE) for v in values)
        role = next(iter(_properties(component, "cdx:crypto:certRole")), "")
        return role.lower() != "leaf" if role else None


# --------------------------------------------------------------------------- entry points


def _load(path: Path) -> Json:
    try:
        document = json.loads(path.read_bytes())  # bytes, so that UTF-16 from PowerShell works
    except (ValueError, RecursionError) as exc:
        raise CbomError(f"{path.name} is not valid JSON (XML CBOMs are not supported)") from exc
    if not isinstance(document, dict) or document.get("bomFormat") != "CycloneDX":
        raise CbomError(f"{path.name} is not a CycloneDX document")
    return document


def import_cboms(paths: list[Path]) -> ScanResult:
    """Read CBOMs into findings. Raises CbomError if a file is not a CycloneDX document."""
    result = ScanResult()
    for path in paths:
        document = _load(path)
        subject = _text(_dict(_dict(document.get("metadata")).get("component")).get("name"))
        # With several CBOMs, a bare "src/app.py" would not say which project it belongs to.
        prefix = f"{subject or path.stem}: " if len(paths) > 1 else ""
        reader = _Reader(document, path.name, prefix)
        part = reader.run()
        made_by = _made_by(document)
        part.targets = [f"{subject or path.stem} (from {path.name}, made by {made_by})"]
        if reader.components:
            part.cboms_imported = 1
        else:
            part.warnings.append(
                f"{path.name} lists no cryptography at all. That often means {made_by} ran without "
                "its crypto scan or could not analyse the language, not that the code uses none"
            )
        result = result.merge(part)
    return result
