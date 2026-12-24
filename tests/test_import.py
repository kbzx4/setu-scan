"""The files in cboms/ are trimmed output of cdxgen 13.11 and CBOMkit 3.0 beta for one folder."""

from __future__ import annotations

import json
import random
from pathlib import Path

import pytest
from typer.testing import CliRunner

from setu_scan.cbom_export import build_cbom
from setu_scan.cbom_import import CbomError, algorithm_specs, import_cboms
from setu_scan.cli import app
from setu_scan.models import AssetType, Finding, ScanResult, Severity
from setu_scan.scanner_static import scan_path
from setu_scan.setu_mapper import assess, assess_all, render_markdown

HERE = Path(__file__).parent
CBOMS = HERE / "cboms"
runner = CliRunner()


def verdicts(result: ScanResult) -> dict[str, Severity]:
    return {item.finding.label: item.severity for item in assess_all(result)}


def bom(*components: dict, **extra: object) -> dict:
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": list(components), **extra}


def asset(name: str, kind: str = "algorithm", ref: str = "", **section: object) -> dict:
    key = {
        "algorithm": "algorithmProperties", "certificate": "certificateProperties",
        "protocol": "protocolProperties",
        "related-crypto-material": "relatedCryptoMaterialProperties",
    }[kind]  # fmt: skip
    return {
        "type": "cryptographic-asset", "name": name, "bom-ref": ref or name,
        "cryptoProperties": {"assetType": kind, key: section},
    }  # fmt: skip


@pytest.fixture
def load(tmp_path: Path):
    def run(document: object, name: str = "cbom.json") -> ScanResult:
        (tmp_path / name).write_text(json.dumps(document), encoding="utf-8")
        return import_cboms([tmp_path / name])

    return run


@pytest.mark.parametrize(
    ("name", "props", "expected"),
    [
        ("RSA-OAEP", {"mode": "ecb", "cryptoFunctions": ["encrypt"]}, {"RSA": "CRITICAL"}),
        ("RSA-2048", {"primitive": "pke", "cryptoFunctions": ["keygen"]}, {"RSA-2048": "HIGH"}),
        ("RSA", {"parameterSetIdentifier": "1024"}, {"RSA-1024": "CRITICAL"}),
        ("RSA/ECB/PKCS1Padding", {}, {"RSA": "CRITICAL"}),
        ("RSA-PKCS1-1.5-SHA-256-2048", {}, {"RSA-2048": "HIGH", "SHA-256": "COMPLIANT"}),
        ("SHA256-RSA", {"primitive": "signature"}, {"RSA": "HIGH", "SHA-256": "COMPLIANT"}),
        ("sha1WithRSAEncryption", {}, {"RSA": "HIGH", "SHA-1": "CRITICAL"}),
        ("ECDSAwithSHA384", {}, {"ECDSA": "HIGH", "SHA-384": "COMPLIANT"}),
        ("ECDSA-secp256r1-SHA-256", {}, {"ECDSA (secp256r1)": "HIGH", "SHA-256": "COMPLIANT"}),
        ("EC", {"ellipticCurve": "nist/P-384"}, {"ECC (secp384r1)": "HIGH"}),
        ("X25519", {}, {"ECDH (X25519)": "HIGH"}),
        ("X25519MLKEM768", {}, {"ML-KEM-768": "COMPLIANT"}),
        ("ML-DSA", {"parameterSetIdentifier": "65"}, {"ML-DSA-65": "COMPLIANT"}),
        ("Kyber768", {}, {"Kyber (pre-standard)": "REVIEW"}),
        ("DES-56-CBC", {"parameterSetIdentifier": "56"}, {"DES-CBC": "CRITICAL"}),
        ("3DES-ECB", {"mode": "ecb"}, {"3DES-ECB": "CRITICAL"}),  # "EC" is not a curve here
        ("AES-ECB-PKCS5", {"mode": "ecb"}, {"AES-ECB": "CRITICAL"}),
        ("AES", {"parameterSetIdentifier": "256", "mode": "gcm"}, {"AES-256-GCM": "COMPLIANT"}),
        ("AES-128-GCM", {}, {"AES-128-GCM": "HIGH"}),
        ("AES-GCM", {"mode": "gcm"}, {"AES-GCM": "REVIEW"}),  # no key size stated
        ("SHA-2", {"parameterSetIdentifier": "256"}, {"SHA-256": "COMPLIANT"}),
        ("SHA-512", {"parameterSetIdentifier": "512"}, {"SHA-512": "COMPLIANT"}),
        ("MD5", {"parameterSetIdentifier": "128"}, {"MD5": "CRITICAL"}),
        ("HMAC-SHA-256", {"primitive": "mac"}, {"SHA-256": "COMPLIANT"}),
        ("PBEWithMD5AndDES", {}, {"MD5": "CRITICAL", "DES": "CRITICAL"}),
        ("bcrypt", {}, {"bcrypt": "REVIEW"}),  # unknown names are kept, not dropped
        ("", {}, {"Unnamed algorithm": "REVIEW"}),
    ],
)  # fmt: skip
def test_algorithm_names(name: str, props: dict, expected: dict[str, str]) -> None:
    found = {
        spec.label: assess(
            Finding(asset_type=AssetType.ALGORITHM, detector="regex", location="a", spec=spec)
        ).severity.value
        for spec in algorithm_specs(name, props)
    }
    assert found == expected


def test_cdxgen_output() -> None:
    result = import_cboms([CBOMS / "cdxgen.json"])
    assert result.targets == ["demo (from cdxgen.json, made by cdxgen 13.11.0)"]
    assert result.warnings == []
    found = verdicts(result)
    assert {k: v.value for k, v in found.items()} == {
        "TLS 1.2": "CRITICAL", "TLS 1.3": "REVIEW",  # both versions are configured
        "ECDSA (secp256r1) private key": "CRITICAL", "RSA-2048 private key": "CRITICAL",
        "X.509 ECDSA (secp256r1) [CN=Test CA]": "CRITICAL",
        "X.509 ECDSA (secp256r1) [CN=leaf.example.in]": "HIGH",
        "X.509 ECDSA (secp384r1) [CN=Test CA 384]": "HIGH",
        "X.509 RSA-2048 [CN=rsa.example.in]": "HIGH",
        "AES-128-GCM": "HIGH", "ECDH": "HIGH", "ECDSA": "HIGH", "RSA-2048": "HIGH",
        "SHA-256": "COMPLIANT",
    }  # fmt: skip


def test_cbomkit_output() -> None:
    files = verdicts(import_cboms([CBOMS / "cbomkit-dir.json"]))
    assert {k: v.value for k, v in files.items()} == {
        "ECC (secp256r1) private key": "CRITICAL", "RSA-2048 private key": "CRITICAL",
        "X.509 ECC (secp256r1) [CN=Test CA]": "CRITICAL",
        "X.509 ECC (secp256r1) [CN=leaf.example.in]": "HIGH",
        "X.509 ECC (secp384r1) [CN=Test CA 384]": "HIGH",
        "X.509 RSA-2048 [CN=rsa.example.in]": "HIGH",
        "RSA-2048": "HIGH",  # pub.pem; the certificates' own algorithms are not counted again
    }  # fmt: skip
    # CBOMkit also calls a key that the code generates a "private-key". It is not a stored key.
    code = verdicts(import_cboms([CBOMS / "cbomkit-code.json"]))
    assert "RSA-2048" in code and not any("private key" in label for label in code)


def test_imported_certificates_get_the_same_severity_as_scanned_ones(tmp_path, ec_key) -> None:
    from conftest import make_cert
    from cryptography.hazmat.primitives.serialization import Encoding

    for name, ca in (("ca.pem", True), ("leaf.pem", False)):
        cert = make_cert(ec_key, cn=name, ca=ca)
        (tmp_path / name).write_bytes(cert.public_bytes(Encoding.PEM))
    native = {a.finding.location: a.severity for a in assess_all(scan_path(tmp_path))}
    imported = import_cboms([CBOMS / "cbomkit-dir.json"])
    severity = {a.finding.location: a.severity for a in assess_all(imported)}
    assert native["ca.pem"] is severity["ca-p256.crt"] is Severity.CRITICAL
    assert native["leaf.pem"] is severity["leaf-p256.crt"] is Severity.HIGH


def test_own_cbom_round_trip(load) -> None:
    scanned = scan_path(HERE / "samples")
    assessments = assess_all(scanned)
    again = verdicts(load(build_cbom(scanned, assessments)))
    expected = {a.finding.label: a.severity for a in assessments if not a.finding.mention}
    assert again == expected


def test_p256_certificate_of_unknown_role_is_reported(load) -> None:
    result = load(bom(
        asset("EC-P256", ref="key"),
        asset("c", "certificate", subjectName="CN=x", subjectPublicKeyRef="key"),
    ))  # fmt: skip
    assert [a.severity for a in assess_all(result)] == [Severity.HIGH]  # and no crash without dates
    assert any("does not say whether" in w and "CN=x" in w for w in result.warnings)


def test_sha1_signed_certificate_is_critical(load) -> None:
    result = load(bom(
        asset("RSA-2048", ref="key"), asset("SHA1-RSA", ref="sig"),
        asset("c", "certificate", subjectPublicKeyRef="key", signatureAlgorithmRef="sig"),
    ))  # fmt: skip
    assert "signed with SHA-1" in assess_all(result)[0].reason


def test_locations(load) -> None:
    both = asset("MD5")
    both["evidence"] = {"occurrences": [{"location": "src/a.js"}, {"location": "b.js#7"}]}
    both["properties"] = [
        {"name": "cdx:crypto:sourceLocation", "value": "src\\a.js:12:5"},
        {"name": "cdx:crypto:sourceLocation", "value": "C:\\x\\c.js:3"},
    ]
    result = load(bom(both, asset("SHA-1")))
    assert {f.where for f in result.findings} == {
        "b.js:7", "src/a.js:12", "C:/x/c.js:3", "cbom.json",  # no location given: name the CBOM
    }  # fmt: skip


def test_nested_components_ssh_and_skipped_material(load) -> None:
    library = {"type": "library", "name": "lib", "components": [asset("MD5")]}
    result = load(bom(
        library, asset("PRNG"), asset("iv", "related-crypto-material", type="nonce"),
        asset("ssh", "protocol", type="ssh", version="2.0"),
        asset("k", "related-crypto-material", type="secret-key"),
    ))  # fmt: skip
    assert verdicts(result) == {
        "MD5": Severity.CRITICAL, "SSH 2.0": Severity.REVIEW,
        "Key, algorithm not stated": Severity.REVIEW,
    }  # fmt: skip
    assert "PRNG" in result.warnings[0] and "nonce" in result.warnings[0]


def test_key_material_values_never_reach_the_report(load) -> None:
    key = asset("k", "related-crypto-material", type="private-key", format="PEM", value="S3CRET")
    result = load(bom(key))
    assert result.findings[0].private_key
    assert "S3CRET" not in render_markdown(result, assess_all(result)) + result.model_dump_json()


def test_several_cboms_name_the_project_of_each_location(tmp_path: Path) -> None:
    for name in ("pay", "auth"):
        document = bom(asset("MD5"), metadata={"component": {"name": name}})
        (tmp_path / f"{name}.json").write_text(json.dumps(document), encoding="utf-16")
    result = import_cboms([tmp_path / "pay.json", tmp_path / "auth.json"])
    assert [f.location for f in result.findings] == ["pay: pay.json", "auth: auth.json"]


@pytest.mark.parametrize("content", ["", "<bom/>", "[]", "{}", '{"spdxVersion": "2.3"}', "[" * 200_000])
def test_other_files_are_rejected(tmp_path: Path, content: str) -> None:
    (tmp_path / "x.json").write_text(content, encoding="utf-8")
    with pytest.raises(CbomError):
        import_cboms([tmp_path / "x.json"])
    assert runner.invoke(app, ["import", str(tmp_path / "x.json")]).exit_code == 2


def test_damaged_documents_never_crash(load) -> None:
    """Replace random values in real CBOMs with values of the wrong type."""
    rng = random.Random(1)
    junk = [None, True, -1, 10**30, "", "\x1b[31m", "1:2:3", [], [None], {}, {"ref": 1}, [[{}]]]

    def damage(value: object) -> object:
        if rng.random() < 0.06:
            return rng.choice(junk)
        if isinstance(value, dict):
            return {k: damage(v) for k, v in value.items()}
        return [damage(v) for v in value] if isinstance(value, list) else value

    originals = [json.loads(p.read_text(encoding="utf-8")) for p in CBOMS.glob("*.json")]
    for round_ in range(150):
        document = {k: damage(v) for k, v in originals[round_ % len(originals)].items()}
        result = load({**document, "bomFormat": "CycloneDX"})
        assert "\x1b" not in render_markdown(result, assess_all(result))


def test_cli_import(tmp_path: Path) -> None:
    report = tmp_path / "report.md"
    args = ["import", str(CBOMS / "cdxgen.json"), str(CBOMS / "cbomkit-dir.json")]
    done = runner.invoke(app, [*args, "--out-report", str(report)])
    assert done.exit_code == 0, done.output
    text = report.read_text(encoding="utf-8")
    assert "2 imported CBOM(s)" in text and "made by CBOMkit" in text
    assert "only as complete and accurate" in text


def test_cli_import_of_an_empty_cbom_is_not_a_pass(tmp_path: Path) -> None:
    (tmp_path / "e.json").write_text(json.dumps(bom()), encoding="utf-8")
    done = runner.invoke(app, ["import", str(tmp_path / "e.json")])
    assert done.exit_code == 1
    assert "lists no cryptography" in " ".join(done.output.split())
