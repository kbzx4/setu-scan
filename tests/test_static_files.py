from __future__ import annotations

import time
from pathlib import Path

import pytest
from conftest import by_label, key_pem, labels, make_cert
from cryptography.hazmat.primitives.serialization import Encoding

from setu_scan.models import AssetType, Severity
from setu_scan.scanner_static import scan_path
from setu_scan.setu_mapper import assess, assess_all


@pytest.mark.parametrize(
    ("name", "source", "expected"),
    [
        ("a.js", "crypto.createHash('md5')", {"MD5"}),
        ("a.js", "crypto.createCipheriv('aes-128-ecb', k, null)", {"AES-128-ECB"}),
        ("a.ts", "generateKeyPairSync('rsa', { modulusLength: 2048 })", {"RSA-2048"}),
        ("a.js", "jwt.sign(p, k, { algorithm: 'RS256' })", {"RSA", "SHA-256"}),
        ("A.java", 'Cipher.getInstance("RSA/ECB/PKCS1Padding");', {"RSA"}),  # not ECB mode
        ("A.java", 'Cipher.getInstance("AES");', {"AES-ECB"}),  # the JCA default mode
        ("A.java", 'Cipher.getInstance("AES/GCM/NoPadding");', {"AES-GCM"}),
        ("A.java", 'KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");\ng.initialize(1024);',
         {"RSA-1024"}),
        ("A.java", 'Signature.getInstance("SHA1withRSA");', {"SHA-1", "RSA"}),
        ("A.java", 'Cipher.getInstance("RC2");', {"RC2-ECB"}),
        ("A.java", 'String c = "IDEA";', {"IDEA"}),
        ("a.js", "const version = '2.0.0-rc2'", set()),
        ("a.go", "k, _ := rsa.GenerateKey(rand.Reader, 4096)", {"RSA-4096"}),
        ("a.go", "ecdsa.GenerateKey(elliptic.P256(), r)", {"ECDSA", "ECC (secp256r1)"}),
        ("a.go", "&tls.Config{MinVersion: tls.VersionTLS10}", {"TLS 1.0"}),
        ("a.c", "EVP_aes_128_cbc(); EVP_sha1();", {"AES-128-CBC", "SHA-1"}),
        ("a.cpp", "DH_generate_parameters_ex(dh, 2048, 2, NULL); DSA_new();", {"DH", "DSA"}),
        (".env", "JWT_ALG=ES256\nCIPHER=AES-256-GCM", {"ECDSA (secp256r1)", "SHA-256", "AES-256-GCM"}),
        ("nginx.conf", "ssl_protocols TLSv1.1 TLSv1.2;", {"TLS 1.1", "TLS 1.2"}),
        ("nginx.conf", "ssl_ciphers HIGH:!aNULL:!MD5;", set()),
        ("httpd.conf", "SSLProtocol all -SSLv3 -TLSv1", set()),
        ("nginx.conf", "ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256;", {"ECDH", "RSA", "AES-128-GCM"}),
        ("nginx.conf", "ssl_ecdh_curve X25519MLKEM768;", {"ML-KEM-768"}),
        # Comments and lookalikes
        ("a.js", "// md5 is bad\n/* RSA\n SHA1 */ const universal = obj.key;", set()),
        ("a.js", "fetch('http://x.in') // md5", set()),
        ("app.yaml", "# use RSA\nname: parsable", set()),
        ("package-lock.json", '{"integrity": "sha1-abc"}', set()),
        ("bom.json", '{"bomFormat": "CycloneDX", "name": "MD5"}', set()),
    ],
)  # fmt: skip
def test_regex_detection(scan, name: str, source: str, expected: set[str]) -> None:
    assert labels(scan(name, source)) == expected


@pytest.mark.parametrize(
    ("name", "source"),
    [
        ("labels.properties", "hint=Run the RSA code in the editor first"),
        ("quiz.json", '{"text": "Is the data encrypted with AES-128 by default?"}'),
        ("de.json", '{"t": "Der Server verwendet noch MD5 als Verfahren hier leider"}'),
        ("a.js", "throw new Error('The RSA key must not be empty');"),
        ("A.java", 'log.warn("You should not use MD5 for passwords");'),
        ("a.xml", "<notes>This rule is for the SHA1 helper</notes>"),
        ("a.xml", "<sha1>da39a3ee5e6b4b0d3255bfef95601890afd80709</sha1>"),
        ("a.yaml", "image: app@sha256:" + "0a" * 32),
    ],
)
def test_prose_and_checksums_are_only_mentions(scan, name: str, source: str) -> None:
    result = scan(name, source)
    assert result.findings
    assert {assess(f).severity for f in result.findings} == {Severity.REVIEW}


@pytest.mark.parametrize(
    ("name", "source"),
    [
        ("ci.yaml", "run: openssl dgst -md5 for the file in this folder"),
        ("ci.yaml", "digest: md5"),
        ("a.js", "db.query('SELECT MD5(password) FROM users WHERE id is not null')"),
        ("a.js", "db.query('update the users with md5(password) for this id')"),
        ("A.java", 'MessageDigest.getInstance("MD5");'),
        ("nginx.conf", "ssl_ciphers RC4-MD5:HIGH;"),
        ("a.json", '{"description": "This is the name of the app", "hash": "md5"}'),
        ("a.js", "log('this is the hash for you'); createHash('md5')"),
    ],
)
def test_real_use_is_not_downgraded_to_a_mention(scan, name: str, source: str) -> None:
    result = scan(name, source)
    assert Severity.CRITICAL in {assess(f).severity for f in result.findings}


def test_bare_answers_in_a_text_file_are_mentions(scan) -> None:
    questions = [f'"Which of the options is best for case {n}?"' for n in range(6)]
    result = scan("quiz.json", "[" + ",\n".join([*questions, '"RSA-4096"']) + "]")
    assert assess(by_label(result, "RSA-4096")).severity is Severity.REVIEW


def test_line_numbers_survive_comment_removal(scan) -> None:
    result = scan("a.js", "/* one\n two */\n// three\nmd5(x);\n")
    assert by_label(result, "MD5").line == 4


def test_key_path_reference(scan) -> None:
    result = scan("app.yaml", "tls:\n  cert: /etc/ssl/server.pem\n")
    finding = result.findings[0]
    assert finding.line == 2 and "server.pem" in (finding.context or "")
    assert assess(finding).severity is Severity.REVIEW


def test_certificate_and_keys(scan, tmp_path: Path, rsa_key, ec_key) -> None:
    (tmp_path / "server.crt").write_bytes(
        make_cert(rsa_key, days=-5).public_bytes(Encoding.PEM)
        + make_cert(ec_key).public_bytes(Encoding.PEM)
    )
    (tmp_path / "der.cer").write_bytes(make_cert(ec_key).public_bytes(Encoding.DER))
    (tmp_path / "locked.key").write_bytes(key_pem(ec_key, b"pw"))
    result = scan("server.key", key_pem(rsa_key))

    certs = [f for f in result.findings if f.asset_type is AssetType.CERTIFICATE]
    assert len(certs) == 3
    expired = next(f for f in certs if f.spec.algorithm == "RSA")
    assert expired.certificate and expired.certificate.subject == "CN=localhost"
    assert expired.certificate.signature_hash == "SHA-256"
    assert expired.spec.key_size == 2048
    assert "expired" in assess(expired).reason
    assert assess(by_label(result, "RSA-2048 private key")).severity is Severity.CRITICAL
    assert "encrypted" in (by_label(result, "Unknown private key").context or "")


def test_malformed_certificate_is_a_warning(scan) -> None:
    result = scan("bad.pem", "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")
    assert not result.findings
    assert "unreadable certificate" in result.warnings[0]


@pytest.mark.parametrize("name", ["config.js", "settings.py", ".env"])
def test_embedded_key_is_found_and_never_echoed(scan, ec_key, name: str) -> None:
    pem = key_pem(ec_key).decode().strip().replace("\n", "\\n")
    result = scan(name, f'KEY = "{pem}"\n')
    finding = by_label(result, "ECC (secp256r1) private key")
    assert assess(finding).severity is Severity.CRITICAL
    secret = pem.split("\\n")[1]
    assert secret not in result.model_dump_json()
    assert secret not in str(assess_all(result))


def test_gitignore_and_skipped_directories(tmp_path: Path) -> None:
    files = {
        ".gitignore": "ignored/\n*.gen.js\n",
        "ignored/a.js": "md5()",
        "b.gen.js": "md5()",
        "sub/.gitignore": "!keep.gen.js\n",
        "sub/keep.gen.js": "md5()",
        "node_modules/x/a.js": "md5()",
        "my-env/pyvenv.cfg": "",
        "my-env/a.py": "import hashlib\nhashlib.md5()",
    }
    for name, content in files.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    result = scan_path(tmp_path)
    assert {f.location for f in result.findings} == {"sub/keep.gen.js"}
    assert result.paths_ignored == 2
    everything = scan_path(tmp_path, use_gitignore=False)
    assert {f.location for f in everything.findings} == {
        "ignored/a.js", "b.gen.js", "sub/keep.gen.js",
    }  # fmt: skip


def test_parent_gitignore_applies_to_a_subdirectory(tmp_path: Path) -> None:
    (tmp_path / ".git").mkdir()
    (tmp_path / "app").mkdir()
    (tmp_path / ".gitignore").write_text("app/secret.js\n", encoding="utf-8")
    (tmp_path / "app" / "secret.js").write_text("md5()", encoding="utf-8")
    assert not scan_path(tmp_path / "app").findings


@pytest.mark.parametrize(
    ("name", "unit"),
    [("a.yaml", "<!-- "), ("b.yaml", "-"), ("c.yaml", "md5:"), ("a.js", "/* x "), ("a.pem", "-----BEGIN CERTIFICATE-----\n")],
)
def test_malformed_input_scans_in_linear_time(scan, name: str, unit: str) -> None:
    started = time.monotonic()
    scan(name, unit * (400_000 // len(unit)))
    assert time.monotonic() - started < 10  # took minutes when matching was quadratic


def test_large_file_is_skipped_with_a_warning(scan) -> None:
    result = scan("big.js", "md5();\n" + " " * (2 * 1024 * 1024))
    assert not result.findings and "larger than" in result.warnings[0]
