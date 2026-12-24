"""Certificate and key parsing shared by the file and TLS scanners."""

from __future__ import annotations

import re
import warnings

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import (
    dh, dsa, ec, ed448, ed25519, rsa, x448, x25519,
)  # fmt: skip

from setu_scan.algorithms import curve_spec, normalize_hash, pqc_spec
from setu_scan.models import AlgoSpec, CertificateInfo

# The body may not contain another header, which keeps matching linear on malformed files.
PEM_BLOCK = re.compile(
    rb"-----BEGIN (?P<label>[A-Z0-9 ]{1,64})-----(?:(?!-----BEGIN ).)*?-----END (?P=label)-----",
    re.DOTALL,
)

# Errors that malformed or exotic input can legitimately raise in `cryptography`.
PARSE_ERRORS = (ValueError, TypeError, UnsupportedAlgorithm, x509.InvalidVersion)

_NIST_SIGS = "2.16.840.1.101.3.4.3."
_PQC_OIDS: dict[str, str] = {
    f"{_NIST_SIGS}17": "ML-DSA-44", f"{_NIST_SIGS}18": "ML-DSA-65", f"{_NIST_SIGS}19": "ML-DSA-87",
    **{f"{_NIST_SIGS}{n}": "SLH-DSA" for n in range(20, 32)},
    "2.16.840.1.101.3.4.4.1": "ML-KEM-512", "2.16.840.1.101.3.4.4.2": "ML-KEM-768",
    "2.16.840.1.101.3.4.4.3": "ML-KEM-1024",
}  # fmt: skip


def describe_key(key: object) -> AlgoSpec:
    """Describe a public or private key object from ``cryptography``."""
    if isinstance(key, (rsa.RSAPublicKey, rsa.RSAPrivateKey)):
        return AlgoSpec(algorithm="RSA", key_size=key.key_size)
    if isinstance(key, (ec.EllipticCurvePublicKey, ec.EllipticCurvePrivateKey)):
        return curve_spec(key.curve.name)
    if isinstance(key, (dsa.DSAPublicKey, dsa.DSAPrivateKey)):
        return AlgoSpec(algorithm="DSA", key_size=key.key_size)
    if isinstance(key, (dh.DHPublicKey, dh.DHPrivateKey)):
        return AlgoSpec(algorithm="DH", key_size=key.key_size)
    if isinstance(key, (ed25519.Ed25519PublicKey, ed25519.Ed25519PrivateKey)):
        return curve_spec("ed25519")
    if isinstance(key, (ed448.Ed448PublicKey, ed448.Ed448PrivateKey)):
        return curve_spec("ed448")
    if isinstance(key, (x25519.X25519PublicKey, x25519.X25519PrivateKey)):
        return curve_spec("x25519")
    if isinstance(key, (x448.X448PublicKey, x448.X448PrivateKey)):
        return curve_spec("x448")
    # Newer `cryptography` releases expose ML-KEM / ML-DSA classes.
    return pqc_spec(type(key).__name__) or AlgoSpec(algorithm="Unknown")


def _public_key_spec(cert: x509.Certificate) -> AlgoSpec:
    try:
        return describe_key(cert.public_key())
    except PARSE_ERRORS:
        oid = cert.public_key_algorithm_oid.dotted_string
        return pqc_spec(_PQC_OIDS.get(oid, "")) or AlgoSpec(algorithm=f"Unknown (OID {oid})")


def _signature(cert: x509.Certificate) -> tuple[str, str, str | None]:
    """Return (display name, key algorithm family, hash name)."""
    oid = cert.signature_algorithm_oid
    if oid.dotted_string in _PQC_OIDS:
        name = _PQC_OIDS[oid.dotted_string]
        spec = pqc_spec(name)
        return name, spec.algorithm if spec else name, None
    display = getattr(oid, "_name", "") or oid.dotted_string
    low = display.lower()
    family = next(
        (v for k, v in (("ecdsa", "ECDSA"), ("dsa", "DSA"), ("rsa", "RSA"), ("ed", "EdDSA"))
         if k in low),
        "Unknown",
    )  # fmt: skip
    digest: str | None = None
    try:
        algorithm: hashes.HashAlgorithm | None = cert.signature_hash_algorithm
        digest = normalize_hash(algorithm.name) if algorithm else None
    except PARSE_ERRORS:
        pass
    return display, family, digest


def _is_ca(cert: x509.Certificate) -> bool:
    try:
        return cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    except (*PARSE_ERRORS, x509.ExtensionNotFound, x509.DuplicateExtension):
        return False


def describe_certificate(cert: x509.Certificate) -> CertificateInfo:
    display, family, digest = _signature(cert)
    return CertificateInfo(
        subject=cert.subject.rfc4514_string() or "(empty subject)",
        issuer=cert.issuer.rfc4514_string() or "(empty issuer)",
        not_before=cert.not_valid_before_utc,
        not_after=cert.not_valid_after_utc,
        public_key=_public_key_spec(cert),
        signature_algorithm=display,
        signature_key_algorithm=family,
        signature_hash=digest,
        fingerprint_sha256=cert.fingerprint(hashes.SHA256()).hex(),
        is_ca=_is_ca(cert),
    )


def load_certificate(data: bytes, *, der: bool = False) -> CertificateInfo:
    """Parse one certificate. Raises one of PARSE_ERRORS on bad input."""
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")  # non-conforming certificates trigger deprecation noise
        loader = x509.load_der_x509_certificate if der else x509.load_pem_x509_certificate
        return describe_certificate(loader(data))


def describe_private_pem(block: bytes, label: str) -> tuple[AlgoSpec, str | None]:
    """Identify a private key PEM block, falling back to its header if it cannot be opened."""
    header = label.removesuffix("PRIVATE KEY").strip()
    fallback = AlgoSpec(algorithm={"RSA": "RSA", "EC": "ECC", "DSA": "DSA"}.get(header, "Unknown"))
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            if header == "OPENSSH":
                return describe_key(serialization.load_ssh_private_key(block, password=None)), None
            return describe_key(serialization.load_pem_private_key(block, password=None)), None
    except TypeError:
        return fallback, "encrypted; key details not readable"
    except PARSE_ERRORS:
        return fallback, "could not be parsed"
