"""Algorithm name normalisation shared by every scanner."""

from __future__ import annotations

import re

from setu_scan.models import AlgoSpec, Usage

_CURVES: dict[str, tuple[str, int]] = {
    "secp192r1": ("secp192r1", 192), "prime192v1": ("secp192r1", 192), "p192": ("secp192r1", 192),
    "nist192p": ("secp192r1", 192),
    "secp224r1": ("secp224r1", 224), "p224": ("secp224r1", 224), "nist224p": ("secp224r1", 224),
    "secp256r1": ("secp256r1", 256), "prime256v1": ("secp256r1", 256), "p256": ("secp256r1", 256),
    "nist256p": ("secp256r1", 256),
    "secp384r1": ("secp384r1", 384), "p384": ("secp384r1", 384), "nist384p": ("secp384r1", 384),
    "secp521r1": ("secp521r1", 521), "p521": ("secp521r1", 521), "nist521p": ("secp521r1", 521),
    "secp256k1": ("secp256k1", 256),
    "brainpoolp256r1": ("brainpoolP256r1", 256), "brainpoolp384r1": ("brainpoolP384r1", 384),
    "brainpoolp512r1": ("brainpoolP512r1", 512),
    "x25519": ("X25519", 256), "curve25519": ("X25519", 256), "x448": ("X448", 448),
    "ed25519": ("Ed25519", 256), "ed448": ("Ed448", 448),
}  # fmt: skip


def curve_spec(name: str, algorithm: str = "ECC", usage: Usage = Usage.UNSPECIFIED) -> AlgoSpec:
    """Build a spec for a named curve, picking ECDH/EdDSA for single-purpose curves."""
    canonical, bits = _CURVES.get(re.sub(r"[-_]", "", name).lower(), (name, None))
    if canonical.startswith("X"):
        algorithm, usage = "ECDH", Usage.KEY_EXCHANGE
    elif canonical.startswith("Ed"):
        algorithm, usage = "EdDSA", Usage.SIGNATURE
    return AlgoSpec(algorithm=algorithm, key_size=bits, curve=canonical, usage=usage)


def find_curve(text: str) -> str | None:
    """Find a known curve name inside a longer one, such as ECDSA-P256."""
    compact = re.sub(r"[-_ ]", "", text).lower()
    # Longest first, because "secp256r1" and "brainpoolp256r1" both contain "p256".
    return next((n for n in sorted(_CURVES, key=len, reverse=True) if n in compact), None)


def normalize_hash(name: str) -> str | None:
    """Map ``sha_256``, ``SHA3-256``, ``md5`` ... to a canonical name, or None."""
    n = re.sub(r"[-_/ ]", "", name).lower()
    if n in {"md2", "md4", "md5"}:
        return n.upper()
    if n in {"sha", "sha1"}:
        return "SHA-1"
    if m := re.fullmatch(r"sha(?:2)?(224|256|384|512)", n):
        return f"SHA-{m[1]}"
    if m := re.fullmatch(r"sha512(224|256)", n):
        return f"SHA-512/{m[1]}"
    if m := re.fullmatch(r"sha3(224|256|384|512)", n):
        return f"SHA3-{m[1]}"
    if m := re.fullmatch(r"shake(128|256)", n):
        return f"SHAKE{m[1]}"
    if m := re.fullmatch(r"blake(2b|2s|3)", n):
        return f"BLAKE{m[1]}"
    if n in {"ripemd", "ripemd160"}:
        return "RIPEMD-160"
    return None


def hash_spec(name: str, usage: Usage = Usage.HASH) -> AlgoSpec | None:
    canonical = normalize_hash(name)
    return AlgoSpec(algorithm=canonical, usage=usage) if canonical else None


def pqc_spec(name: str) -> AlgoSpec | None:
    """Recognise the NIST post-quantum algorithms in any common spelling."""
    n = re.sub(r"[-_ ]", "", name).lower()
    if m := re.search(r"mlkem(512|768|1024)?", n):
        return AlgoSpec(
            algorithm="ML-KEM", key_size=int(m[1]) if m[1] else None, usage=Usage.KEY_EXCHANGE
        )
    if m := re.search(r"mldsa(44|65|87)?", n):
        return AlgoSpec(
            algorithm="ML-DSA", key_size=int(m[1]) if m[1] else None, usage=Usage.SIGNATURE
        )
    if m := re.search(r"(?:fndsa|falcon)(512|1024)?", n):
        return AlgoSpec(
            algorithm="FN-DSA", key_size=int(m[1]) if m[1] else None, usage=Usage.SIGNATURE
        )
    if re.search(r"slhdsa|sphincs", n):
        return AlgoSpec(algorithm="SLH-DSA", usage=Usage.SIGNATURE)
    return None


def jose_specs(alg: str) -> list[AlgoSpec]:
    """Expand a JOSE ``alg`` value such as RS256 or ES384."""
    if m := re.fullmatch(r"(RS|PS|ES|HS)(256|384|512)(K?)", alg):
        family, digest = m[1], AlgoSpec(algorithm=f"SHA-{m[2]}", usage=Usage.HASH)
        if family == "HS":
            return [digest.model_copy(update={"usage": Usage.MAC})]
        if family == "ES":
            curve = "secp256k1" if m[3] else {"256": "p256", "384": "p384", "512": "p521"}[m[2]]
            return [curve_spec(curve, "ECDSA", Usage.SIGNATURE), digest]
        return [AlgoSpec(algorithm="RSA", usage=Usage.SIGNATURE), digest]
    if alg == "EdDSA":
        return [AlgoSpec(algorithm="EdDSA", usage=Usage.SIGNATURE)]
    pqc = pqc_spec(alg)
    return [pqc] if pqc else []


def parse_cipher_suite(name: str) -> list[AlgoSpec]:
    """Decompose an IANA or OpenSSL cipher suite name into its algorithms.

    The PRF hash of AEAD suites is left out: it is not an independent choice.
    """
    n = name.upper().replace("-", "_")
    specs: list[AlgoSpec] = []
    if not n.startswith("TLS_") or "_WITH_" in n:  # TLS 1.3 suites do not name a key exchange
        if "ECDH" in n:
            specs.append(AlgoSpec(algorithm="ECDH", usage=Usage.KEY_EXCHANGE))
        elif re.search(r"(?:^|_)(?:A?DHE?|EDH)_", n):
            specs.append(AlgoSpec(algorithm="DH", usage=Usage.KEY_EXCHANGE))
        elif "PSK" not in n:
            specs.append(AlgoSpec(algorithm="RSA", usage=Usage.ENCRYPTION))
        if specs and specs[0].usage is Usage.KEY_EXCHANGE:
            if "ECDSA" in n:
                specs.append(AlgoSpec(algorithm="ECDSA", usage=Usage.SIGNATURE))
            elif "RSA" in n:
                specs.append(AlgoSpec(algorithm="RSA", usage=Usage.SIGNATURE))
            elif "DSS" in n:
                specs.append(AlgoSpec(algorithm="DSA", usage=Usage.SIGNATURE))

    enc = Usage.ENCRYPTION
    aead = False
    if "CHACHA20" in n:
        specs.append(AlgoSpec(algorithm="ChaCha20-Poly1305", key_size=None, usage=enc))
        aead = True
    elif m := re.search(r"(AES|CAMELLIA|ARIA)_?(128|256)(?:_(GCM|CCM))?", n):
        aead = m[3] is not None
        specs.append(
            AlgoSpec(
                algorithm={"AES": "AES", "CAMELLIA": "Camellia", "ARIA": "ARIA"}[m[1]],
                key_size=int(m[2]),
                mode=(m[3] or "CBC").lower(),
                usage=enc,
            )
        )
    elif "3DES" in n or "CBC3" in n:
        specs.append(AlgoSpec(algorithm="3DES", mode="cbc", usage=enc))
    elif "RC4" in n:
        specs.append(AlgoSpec(algorithm="RC4", usage=enc))
    elif "DES" in n:
        specs.append(AlgoSpec(algorithm="DES", mode="cbc", usage=enc))
    if not aead and (m := re.search(r"_(SHA\d*|MD5)$", n)):
        mac = hash_spec(m[1], Usage.MAC)
        if mac:
            specs.append(mac)
    return specs
