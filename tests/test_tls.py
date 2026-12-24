"""TLS tests against local servers only; nothing here needs the internet."""

from __future__ import annotations

import socket
import ssl
import subprocess
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path

import pytest
from conftest import key_pem, make_cert
from cryptography.hazmat.primitives.serialization import Encoding

from setu_scan import scanner_tls
from setu_scan.algorithms import parse_cipher_suite
from setu_scan.models import PqcStatus, Severity
from setu_scan.scanner_tls import find_openssl, interpret_probe, parse_target, scan_domains
from setu_scan.setu_mapper import assess_all

OPENSSL = find_openssl()
needs_pqc = pytest.mark.skipif(
    OPENSSL is None or not OPENSSL.supports_pqc, reason="needs OpenSSL 3.5+ on PATH"
)


@pytest.fixture(scope="module")
def cert_files(tmp_path_factory, ec_key) -> tuple[Path, Path]:
    folder = tmp_path_factory.mktemp("tls")
    cert, key = folder / "c.pem", folder / "k.pem"
    cert.write_bytes(make_cert(ec_key).public_bytes(Encoding.PEM))
    key.write_bytes(key_pem(ec_key))
    return cert, key


@pytest.fixture
def server(cert_files) -> Iterator[Callable[[ssl.TLSVersion], int]]:
    """Start a throwaway TLS server limited to one protocol version."""
    sockets: list[socket.socket] = []

    def start(version: ssl.TLSVersion) -> int:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(*map(str, cert_files))
        context.minimum_version = context.maximum_version = version
        listener = socket.create_server(("127.0.0.1", 0))
        sockets.append(listener)

        def serve() -> None:
            while True:
                try:
                    client, _ = listener.accept()
                except OSError:
                    return
                try:
                    client.settimeout(5)
                    with context.wrap_socket(client, server_side=True) as conn:
                        conn.recv(1)
                except OSError:
                    client.close()

        threading.Thread(target=serve, daemon=True).start()
        return listener.getsockname()[1]

    yield start
    for item in sockets:
        item.close()


@pytest.mark.parametrize(
    ("target", "expected"),
    [
        ("api.example.in", ("api.example.in", 443)),
        ("api.example.in:8443", ("api.example.in", 8443)),
        ("https://api.example.in/path", ("api.example.in", 443)),
        ("[::1]:8443", ("::1", 8443)),
        ("::1", ("::1", 443)),
    ],
)
def test_parse_target(target: str, expected: tuple[str, int]) -> None:
    assert parse_target(target) == expected


@pytest.mark.parametrize("target", ["", "host:99999", "-help", "a b", "host:abc", "[zz]:1"])
def test_bad_targets_become_warnings(target: str) -> None:
    result = scan_domains([target])
    assert not result.endpoints and len(result.warnings) == 1


def test_tls12_endpoint(server) -> None:
    port = server(ssl.TLSVersion.TLSv1_2)
    result = scan_domains([f"127.0.0.1:{port}"], timeout=5)
    endpoint = result.endpoints[0]
    assert endpoint.tls_version == "1.2"
    assert endpoint.pqc_status is PqcStatus.NOT_SUPPORTED
    assert endpoint.verification_error and not endpoint.trusted
    assert not endpoint.public_facing
    assert endpoint.chain[0].public_key.curve == "secp256r1"
    protocol = next(a for a in assess_all(result) if a.finding.asset_type == "protocol")
    assert protocol.severity is Severity.CRITICAL


def test_probe_is_flagged_as_skipped_with_old_openssl(server, monkeypatch) -> None:
    monkeypatch.setattr(
        scanner_tls, "find_openssl", lambda: scanner_tls.OpenSSL("x", (3, 0, 15), "OpenSSL 3.0.15")
    )
    port = server(ssl.TLSVersion.TLSv1_3)
    result = scan_domains([f"127.0.0.1:{port}"], timeout=5)
    endpoint = result.endpoints[0]
    assert endpoint.tls_version == "1.3"
    assert endpoint.pqc_status is PqcStatus.SKIPPED
    assert "3.0.15" in endpoint.pqc_detail
    # Unknown must never be reported as a pass or a failure.
    protocol = next(a for a in assess_all(result) if a.finding.asset_type == "protocol")
    assert protocol.severity is Severity.REVIEW


@contextmanager
def openssl_server(cert_files: tuple[Path, Path], groups: str) -> Iterator[int]:
    assert OPENSSL is not None
    with socket.create_server(("127.0.0.1", 0)) as probe:
        port = probe.getsockname()[1]
    process = subprocess.Popen(
        [OPENSSL.path, "s_server", "-accept", f"127.0.0.1:{port}", "-cert", str(cert_files[0]),
         "-key", str(cert_files[1]), "-tls1_3", "-groups", groups, "-quiet"],
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )  # fmt: skip
    try:
        for _ in range(50):
            try:
                socket.create_connection(("127.0.0.1", port), timeout=1).close()
                break
            except OSError:
                time.sleep(0.1)
        yield port
    finally:
        process.kill()
        process.wait()


@needs_pqc
@pytest.mark.parametrize(
    ("groups", "status", "severity"),
    [
        ("X25519MLKEM768:X25519", PqcStatus.SUPPORTED, Severity.COMPLIANT),
        ("X25519", PqcStatus.NOT_SUPPORTED, Severity.HIGH),  # HIGH because loopback is internal
    ],
)
def test_real_pqc_probe(cert_files, groups: str, status: PqcStatus, severity: Severity) -> None:
    with openssl_server(cert_files, groups) as port:
        result = scan_domains([f"127.0.0.1:{port}"], timeout=10)
    endpoint = result.endpoints[0]
    assert endpoint.pqc_status is status, endpoint
    protocol = next(a for a in assess_all(result) if a.finding.asset_type == "protocol")
    assert protocol.severity is severity


def test_unclear_probe_output_is_inconclusive() -> None:
    assert interpret_probe("write:errno=104", 1)[0] is PqcStatus.INCONCLUSIVE


def test_unreachable_hosts_do_not_raise() -> None:
    with socket.create_server(("127.0.0.1", 0)) as probe:
        port = probe.getsockname()[1]
    result = scan_domains([f"127.0.0.1:{port}", "does-not-exist.invalid"], timeout=2)
    assert [ep.reachable for ep in result.endpoints] == [False, False]
    assert len(result.warnings) == 2 and not result.findings


def test_server_that_never_answers_times_out() -> None:
    with socket.create_server(("127.0.0.1", 0)) as silent:
        started = time.monotonic()
        result = scan_domains([f"127.0.0.1:{silent.getsockname()[1]}"], timeout=1)
        assert time.monotonic() - started < 5
    assert result.endpoints[0].error == "connection timed out"


@pytest.mark.parametrize(
    ("suite", "expected"),
    [
        ("TLS_AES_128_GCM_SHA256", ["AES-128-GCM"]),
        ("TLS_CHACHA20_POLY1305_SHA256", ["ChaCha20-Poly1305"]),
        ("ECDHE-RSA-AES256-GCM-SHA384", ["ECDH", "RSA", "AES-256-GCM"]),
        ("AES128-SHA", ["RSA", "AES-128-CBC", "SHA-1"]),
        ("TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA", ["DH", "RSA", "3DES-CBC", "SHA-1"]),
    ],
)
def test_cipher_suite_parsing(suite: str, expected: list[str]) -> None:
    assert [spec.label for spec in parse_cipher_suite(suite)] == expected
