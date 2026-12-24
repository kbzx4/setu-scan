"""Live TLS prober: protocol, cipher, certificate chain and hybrid ML-KEM support."""

from __future__ import annotations

import ipaddress
import os
import re
import socket
import ssl
import subprocess
import warnings
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from setu_scan.algorithms import parse_cipher_suite
from setu_scan.certs import PARSE_ERRORS, load_certificate
from setu_scan.models import (
    AlgoSpec, AssetType, CertificateInfo, Detector, Finding, PqcStatus, ScanResult, TlsEndpoint,
    Usage,
)  # fmt: skip

DEFAULT_TIMEOUT = 10.0
HYBRID_GROUPS = ("X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024")
MIN_PQC_OPENSSL = (3, 5)

_HOSTNAME = re.compile(r"[A-Za-z0-9_](?:[A-Za-z0-9_.-]*[A-Za-z0-9_.])?")


# --------------------------------------------------------------------------- targets


def parse_target(target: str) -> tuple[str, int]:
    """Split ``host``, ``host:port``, ``[v6]:port`` or an https URL. Raises ValueError."""
    text = target.strip()
    try:  # a bare IPv6 address has colons but no port
        return str(ipaddress.IPv6Address(text)), 443
    except ValueError:
        pass
    parts = urlsplit(text if "://" in text else f"//{text}")
    host, port = parts.hostname, parts.port  # .port raises ValueError when out of range
    if not host:
        raise ValueError(f"no hostname in {target!r}")
    if ":" in host:
        host = str(ipaddress.IPv6Address(host))
    else:
        try:
            host = host.encode("idna").decode("ascii") if not host.isascii() else host
        except UnicodeError as exc:
            raise ValueError(f"invalid hostname {host!r}") from exc
        if not _HOSTNAME.fullmatch(host):
            raise ValueError(f"invalid hostname {host!r}")
    return host, port or 443


# --------------------------------------------------------------------------- OpenSSL discovery


@dataclass(frozen=True)
class OpenSSL:
    path: str
    version: tuple[int, ...]
    text: str

    @property
    def supports_pqc(self) -> bool:
        return self.version[:2] >= MIN_PQC_OPENSSL


def _openssl_at(path: str) -> OpenSSL | None:
    try:
        done = subprocess.run(
            [path, "version"], capture_output=True, text=True, timeout=10, errors="replace",
            stdin=subprocess.DEVNULL,
        )  # fmt: skip
    except (OSError, subprocess.SubprocessError):
        return None
    match = re.match(r"OpenSSL (\d+)\.(\d+)\.(\d+)", done.stdout)  # LibreSSL does not match
    if not match:
        return None
    major, minor, patch = (int(part) for part in match.groups())
    return OpenSSL(path, (major, minor, patch), done.stdout.split("  ")[0].strip()[:40])


def find_openssl() -> OpenSSL | None:
    """Return the newest OpenSSL on PATH. ``SETU_OPENSSL`` overrides the search."""
    if override := os.environ.get("SETU_OPENSSL"):
        return _openssl_at(override)
    exe = "openssl.exe" if os.name == "nt" else "openssl"
    # Several copies are common on Windows, and an old one may come first.
    candidates = dict.fromkeys(
        str(Path(entry) / exe)
        for entry in os.environ.get("PATH", "").split(os.pathsep)
        if entry and Path(entry).is_absolute() and (Path(entry) / exe).is_file()
    )
    found = [tool for path in candidates if (tool := _openssl_at(path))]
    return max(found, key=lambda tool: tool.version, default=None)


# --------------------------------------------------------------------------- handshake


def _context(*, verify: bool, legacy: bool = False) -> ssl.SSLContext:
    context = ssl.create_default_context()
    if not verify:
        # The certificate is only being inventoried; no data is sent over this connection.
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    if legacy:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            context.minimum_version = ssl.TLSVersion.TLSv1
        context.set_ciphers("ALL:@SECLEVEL=0")
    return context


def _peer_chain(sock: ssl.SSLSocket) -> list[bytes]:
    """DER certificates as sent by the server, or just the leaf on older Pythons."""
    # Public API from Python 3.13; 3.11 and 3.12 have it on the private object.
    for owner in (sock, getattr(sock, "_sslobj", None)):
        getter = getattr(owner, "get_unverified_chain", None)
        if getter is None:
            continue
        try:
            chain = [
                item if isinstance(item, bytes) else ssl.PEM_cert_to_DER_cert(item.public_bytes())
                for item in getter() or ()
            ]
            if chain:
                return chain
        except (AttributeError, TypeError, ValueError, ssl.SSLError):
            continue
    leaf = sock.getpeercert(binary_form=True)
    return [leaf] if leaf else []


def _handshake(endpoint: TlsEndpoint, context: ssl.SSLContext, timeout: float) -> list[str]:
    """Connect, fill in ``endpoint`` and return warnings about unreadable certificates."""
    problems: list[str] = []
    with socket.create_connection((endpoint.host, endpoint.port), timeout=timeout) as raw:
        endpoint.peer_ip = str(raw.getpeername()[0]).split("%")[0]
        endpoint.public_facing = ipaddress.ip_address(endpoint.peer_ip).is_global
        with context.wrap_socket(raw, server_hostname=endpoint.host) as sock:
            version, cipher = sock.version(), sock.cipher()
            chain: list[CertificateInfo] = []
            for der in _peer_chain(sock):
                try:
                    chain.append(load_certificate(der, der=True))
                except PARSE_ERRORS as exc:
                    problems.append(f"{endpoint.address}: unreadable certificate ({exc})")
    version = version or "unknown"
    endpoint.tls_version = {"TLSv1": "1.0"}.get(version, version.removeprefix("TLSv"))
    endpoint.cipher_suite = cipher[0] if cipher else None
    endpoint.chain = chain
    endpoint.reachable = True
    return problems


def _describe_error(exc: Exception) -> str:
    if isinstance(exc, TimeoutError):
        return "connection timed out"
    if isinstance(exc, socket.gaierror):
        return "hostname could not be resolved"
    if isinstance(exc, ConnectionRefusedError):
        return "connection refused"
    if isinstance(exc, ssl.SSLError):
        return f"TLS handshake failed ({exc.reason or exc})"
    return str(exc) or type(exc).__name__


def _connect(endpoint: TlsEndpoint, timeout: float) -> list[str]:
    """Try a verified handshake, then unverified, then with legacy protocols enabled."""
    try:
        problems = _handshake(endpoint, _context(verify=True), timeout)
        endpoint.trusted = True
        return problems
    except ssl.SSLCertVerificationError as exc:
        endpoint.verification_error = exc.verify_message or "certificate verification failed"
    except (ssl.SSLError, ConnectionResetError):
        pass  # possibly a protocol mismatch; retry below
    except (OSError, ValueError) as exc:
        endpoint.error = _describe_error(exc)
        return []
    last: Exception | None = None
    for legacy in (False, True):
        try:
            problems = _handshake(endpoint, _context(verify=False, legacy=legacy), timeout)
            endpoint.verification_error = endpoint.verification_error or "not verified"
            return problems
        except (OSError, ValueError) as exc:
            last = exc
    endpoint.error = _describe_error(last) if last else "TLS handshake failed"
    return []


# --------------------------------------------------------------------------- PQC probe


def interpret_probe(output: str, returncode: int) -> tuple[PqcStatus, str | None, str]:
    """Interpret ``openssl s_client`` output from a handshake that only offers hybrid groups."""
    group = re.search(r"Negotiated TLS1\.3 group: (\S+)", output)
    if group and "MLKEM" in group[1].upper():
        return PqcStatus.SUPPORTED, group[1], f"negotiated {group[1]}"
    if returncode == 0 and re.search(r"(?:Protocol version|New), ?:? ?TLSv1\.3", output):
        # Only hybrid groups were offered, so a completed TLS 1.3 handshake used one of them.
        return PqcStatus.SUPPORTED, None, "completed a handshake offering only hybrid groups"
    alert = re.search(
        r"alert (handshake failure|illegal parameter|insufficient security|protocol version)",
        output,
    )
    if alert:
        return PqcStatus.NOT_SUPPORTED, None, f"server rejected hybrid groups ({alert[1]})"
    return PqcStatus.INCONCLUSIVE, None, "the server gave no clear answer to a hybrid-only offer"


def probe_pqc(endpoint: TlsEndpoint, openssl: OpenSSL | None, timeout: float) -> None:
    """Set ``pqc_status`` by offering only hybrid ML-KEM groups to the server."""
    if endpoint.tls_version != "1.3":
        endpoint.pqc_status = PqcStatus.NOT_SUPPORTED
        endpoint.pqc_detail = "hybrid ML-KEM requires TLS 1.3"
        return
    if openssl is None or not openssl.supports_pqc:
        have = openssl.text if openssl else "no OpenSSL found on PATH"
        endpoint.pqc_status = PqcStatus.SKIPPED
        endpoint.pqc_detail = (
            f"PQC group probe skipped: needs OpenSSL 3.5+, have {have} "
            f"(Python ssl uses {ssl.OPENSSL_VERSION.split('  ')[0][:24].strip()})"
        )
        return
    try:
        ipaddress.ip_address(endpoint.host)
        sni = ["-noservername"]
    except ValueError:
        sni = ["-servername", endpoint.host]
    command = [
        openssl.path, "s_client", "-connect", endpoint.address, *sni,
        "-tls1_3", "-groups", ":".join(HYBRID_GROUPS),
    ]  # fmt: skip
    try:
        done = subprocess.run(
            command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, errors="replace", timeout=timeout,
        )  # fmt: skip
    except subprocess.TimeoutExpired:
        endpoint.pqc_status = PqcStatus.INCONCLUSIVE
        endpoint.pqc_detail = "the hybrid-only handshake timed out"
        return
    except OSError as exc:
        endpoint.pqc_status = PqcStatus.INCONCLUSIVE
        endpoint.pqc_detail = f"could not run OpenSSL ({exc})"
        return
    endpoint.pqc_status, endpoint.pqc_group, endpoint.pqc_detail = interpret_probe(
        done.stdout, done.returncode
    )


# --------------------------------------------------------------------------- findings


def endpoint_findings(endpoint: TlsEndpoint) -> list[Finding]:
    if not endpoint.reachable:
        return []
    findings = [
        Finding(
            asset_type=AssetType.PROTOCOL, detector=Detector.TLS, location=endpoint.address,
            spec=AlgoSpec(algorithm=f"TLS {endpoint.tls_version}"),
            symbol=endpoint.cipher_suite, context=endpoint.pqc_detail, endpoint=endpoint,
        )
    ]  # fmt: skip
    for spec in parse_cipher_suite(endpoint.cipher_suite or ""):
        # Key exchange is judged on the protocol finding, authentication on the certificate.
        if spec.usage in {Usage.ENCRYPTION, Usage.MAC} and spec.algorithm != "RSA":
            findings.append(
                Finding(
                    asset_type=AssetType.ALGORITHM, detector=Detector.TLS,
                    location=endpoint.address, spec=spec, symbol=endpoint.cipher_suite,
                    endpoint=endpoint,
                )
            )  # fmt: skip
    for index, info in enumerate(endpoint.chain):
        findings.append(
            Finding(
                asset_type=AssetType.CERTIFICATE, detector=Detector.TLS,
                location=endpoint.address, spec=info.public_key, certificate=info,
                is_leaf=index == 0, endpoint=endpoint,
                context=endpoint.verification_error if index == 0 else None,
            )
        )  # fmt: skip
    return findings


def scan_domains(targets: list[str], *, timeout: float = DEFAULT_TIMEOUT) -> ScanResult:
    """Probe every target concurrently. Failures are recorded, never raised."""
    result = ScanResult(targets=list(targets))
    endpoints: list[TlsEndpoint] = []
    for target in dict.fromkeys(targets):
        try:
            host, port = parse_target(target)
            endpoints.append(TlsEndpoint(host=host, port=port))
        except ValueError as exc:
            result.warnings.append(f"Skipped target {target!r}: {exc}")
    openssl = find_openssl() if endpoints else None

    def probe(endpoint: TlsEndpoint) -> list[str]:
        problems = _connect(endpoint, timeout)
        if endpoint.reachable:
            probe_pqc(endpoint, openssl, timeout)
        else:
            problems.append(f"{endpoint.address}: {endpoint.error}")
        return problems

    if endpoints:
        with ThreadPoolExecutor(max_workers=min(8, len(endpoints))) as pool:
            for problems in pool.map(probe, endpoints):
                result.warnings.extend(problems)
    result.endpoints = endpoints
    for endpoint in endpoints:
        result.findings.extend(endpoint_findings(endpoint))
    return result
