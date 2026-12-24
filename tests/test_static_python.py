from __future__ import annotations

from pathlib import Path

import pytest
from conftest import by_label, labels

from setu_scan.models import Severity, Usage
from setu_scan.scanner_static import scan_path
from setu_scan.setu_mapper import assess

SAMPLES = Path(__file__).parent / "samples"


def test_sample_file_line_by_line() -> None:
    """Every line of the sample annotated with a severity produces that severity."""
    lines = (SAMPLES / "vulnerable_app.py").read_text(encoding="utf-8").splitlines()
    result = scan_path(SAMPLES)
    found: dict[int, set[Severity]] = {}
    for finding in result.findings:
        found.setdefault(finding.line or 0, set()).add(assess(finding).severity)
    expected = {
        number: Severity(line.split("# ")[1].split(":")[0])
        for number, line in enumerate(lines, 1)
        if "  # " in line
    }
    # OAEP is reported on the line where the padding is built, one above the encrypt call.
    oaep = next(n for n, line in enumerate(lines, 1) if "oaep = " in line)
    del expected[oaep + 1]
    expected[oaep] = Severity.CRITICAL
    assert len(expected) == 11
    for number, severity in expected.items():
        assert severity in found.get(number, set()), lines[number - 1]
    assert set(found) == set(expected)  # and nothing is reported anywhere else
    assert {"cryptography", "pycryptodome", "hashlib", "ssl", "jwt", "ecdsa"} == set(
        result.libraries
    )


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("import hashlib as h\nh.md5(b'')", {"MD5"}),
        ("from hashlib import sha1 as s\ns(b'')", {"SHA-1"}),
        ("import hashlib, hmac\nhmac.new(b'k', b'm', hashlib.sha1)", {"SHA-1"}),
        ("import hmac\nhmac.new(b'k', b'm', 'sha256')", {"SHA-256"}),
        ("from Crypto.Cipher import DES", {"DES"}),  # imported only
        ("from Cryptodome.Cipher import AES\nAES.new(b'k' * 32, AES.MODE_GCM)", {"AES-256-GCM"}),
        ("from Crypto.Cipher import AES\ndef f(key): AES.new(key, AES.MODE_CBC)", {"AES-CBC"}),
        ("from Crypto.Cipher import AES\nm = AES.MODE_ECB\nAES.new(b'k' * 16, m)", {"AES-128-ECB"}),
        ("from Crypto.PublicKey import RSA\nRSA.generate(1024)", {"RSA-1024"}),
        ("from Crypto.PublicKey import ECC\nECC.generate(curve='P-384')", {"ECC (secp384r1)"}),
        ("from cryptography.fernet import Fernet\nFernet(k)", {"AES-128-CBC"}),
        ("import ecdsa\necdsa.SigningKey.generate()", {"ECDSA (secp192r1)"}),
        ("import jwt\njwt.encode({}, 'k')", {"SHA-256"}),
        ("import jwt\njwt.decode(t, k, algorithms=['ES384'])", {"ECDSA (secp384r1)", "SHA-384"}),
        ("import ssl\nc = ssl.create_default_context()\nc.set_ciphers('HIGH:!MD5:!RC4')", set()),
        ("import ssl\nc = ssl.create_default_context()\nc.set_ciphers('RC4-MD5')",
         {"RSA", "RC4", "MD5"}),
        ("import ssl\nssl.TLSVersion.TLSv1_1", {"TLS 1.1"}),
        ("import oqs\noqs.KeyEncapsulation('ML-KEM-768')", {"ML-KEM-768"}),
        (
            "import os\nfrom cryptography.hazmat.primitives.ciphers import "
            "Cipher, algorithms, modes\nalg = algorithms.AES(os.urandom(16))\n"
            "Cipher(alg, modes.CBC(iv))",
            {"AES-128-CBC"},
        ),
        # Names that merely look like crypto
        ("def md5(x): return x\nmd5(1)\nrsa = 'a'\n", set()),
        ("# hashlib.md5()\n'uses md5'\n", set()),
    ],
)  # fmt: skip
def test_python_detection(scan, source: str, expected: set[str]) -> None:
    assert labels(scan("a.py", source)) == expected


def test_reassigned_or_shadowed_values_are_not_guessed(scan) -> None:
    source = (
        "from cryptography.hazmat.primitives.asymmetric import rsa\n"
        "SIZE = 1024\nSIZE = 4096\nrsa.generate_private_key(65537, SIZE)\n"
    )
    assert labels(scan("a.py", source)) == {"RSA"}


def test_rsa_padding_usage_depends_on_the_call(scan) -> None:
    source = (
        "from cryptography.hazmat.primitives.asymmetric import padding\n"
        "key.sign(m, padding.PKCS1v15(), h)\n"
        "key.decrypt(c, padding.PKCS1v15())\n"
    )
    usages = {f.line: f.spec.usage for f in scan("a.py", source).findings}
    assert usages == {2: Usage.SIGNATURE, 3: Usage.ENCRYPTION}


def test_syntax_error_falls_back_to_regex(scan) -> None:
    result = scan("py2.py", "print 'x'\nh = md5.new()\n")
    assert by_label(result, "MD5").line == 2
    assert "not valid Python 3" in result.warnings[0]


@pytest.mark.parametrize("data", [b"\x00\x01", b"\xff\xfeh\x00", b"", b"(" * 5000])
def test_garbage_does_not_crash(scan, data: bytes) -> None:
    scan("bad.py", data)
