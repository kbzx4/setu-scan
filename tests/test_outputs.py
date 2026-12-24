from __future__ import annotations

import json
from pathlib import Path

import pytest
from conftest import key_pem, make_cert
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import Encoding
from jsonschema import Draft7Validator, FormatChecker
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT7
from typer.testing import CliRunner

from setu_scan.algorithms import curve_spec
from setu_scan.cbom_export import build_cbom
from setu_scan.certs import describe_certificate
from setu_scan.cli import app
from setu_scan.models import (
    AlgoSpec, Assessment, AssetType, Detector, Finding, PqcStatus, ScanResult, Severity, TlsEndpoint, Usage,
)  # fmt: skip
from setu_scan.scanner_static import scan_path
from setu_scan.scanner_tls import endpoint_findings
from setu_scan.setu_mapper import (
    assess, assess_all, group_assets, readiness_score, remediation_plan, render_markdown,
)  # fmt: skip

HERE = Path(__file__).parent
SAMPLES = HERE / "samples"
runner = CliRunner()


def algorithm(name: str, **kwargs: object) -> Finding:
    return Finding(
        asset_type=AssetType.ALGORITHM, detector=Detector.REGEX, location="a.js", line=1,
        spec=AlgoSpec(algorithm=name, **kwargs),
    )  # fmt: skip


@pytest.fixture(scope="module")
def validator() -> Draft7Validator:
    schemas = [json.loads(p.read_text(encoding="utf-8")) for p in (HERE / "schema").glob("*.json")]
    registry = Registry().with_resources(
        (schema["$id"], Resource.from_contents(schema, default_specification=DRAFT7))
        for schema in schemas
    )
    main = next(schema for schema in schemas if "bom-1.6" in schema["$id"])
    return Draft7Validator(main, registry=registry, format_checker=FormatChecker())


@pytest.fixture
def public_endpoint(ec_key) -> TlsEndpoint:
    return TlsEndpoint(
        host="api.example.in", port=443, reachable=True, tls_version="1.3",
        cipher_suite="TLS_AES_256_GCM_SHA384", chain=[describe_certificate(make_cert(ec_key))],
        pqc_status=PqcStatus.SUPPORTED, pqc_group="X25519MLKEM768", pqc_detail="ok",
    )  # fmt: skip


@pytest.mark.parametrize(
    ("finding", "severity"),
    [
        (algorithm("MD5"), Severity.CRITICAL),
        (algorithm("SHA-1", usage=Usage.MAC), Severity.CRITICAL),
        (algorithm("AES", key_size=256, mode="ecb"), Severity.CRITICAL),
        (algorithm("RSA", usage=Usage.ENCRYPTION), Severity.CRITICAL),
        (algorithm("RSA", key_size=1024), Severity.CRITICAL),
        (algorithm("RSA", key_size=4096), Severity.HIGH),
        (algorithm("ECDSA"), Severity.HIGH),
        (algorithm("ECDH"), Severity.HIGH),
        (algorithm("AES", key_size=128, mode="gcm"), Severity.HIGH),
        (algorithm("AES", key_size=256, mode="gcm"), Severity.COMPLIANT),
        (algorithm("AES", mode="gcm"), Severity.REVIEW),  # key size unknown
        (algorithm("AES", key_size=256, mode="cbc"), Severity.REVIEW),
        (algorithm("ChaCha20-Poly1305"), Severity.COMPLIANT),
        (algorithm("SHA-256"), Severity.COMPLIANT),
        (algorithm("SHA-384"), Severity.COMPLIANT),
        (algorithm("SHA3-256"), Severity.COMPLIANT),
        (algorithm("ML-KEM", key_size=768), Severity.COMPLIANT),
        (algorithm("ML-DSA", key_size=65), Severity.COMPLIANT),
        (algorithm("FN-DSA", key_size=512), Severity.COMPLIANT),
    ],
)  # fmt: skip
def test_setu_mapping(finding: Finding, severity: Severity) -> None:
    assert assess(finding).severity is severity


def test_public_endpoint_without_pqc_is_critical(public_endpoint) -> None:
    public_endpoint.pqc_status = PqcStatus.NOT_SUPPORTED
    assert assess(endpoint_findings(public_endpoint)[0]).severity is Severity.CRITICAL


def cert_info(key, *, ca: bool = False):
    return describe_certificate(make_cert(key, ca=ca))


def test_public_leaf_severity_depends_on_the_key(public_endpoint, rsa_key, p384_key, ec_key) -> None:
    def leaf(key) -> Assessment:
        public_endpoint.chain = [cert_info(key)]
        return assess(endpoint_findings(public_endpoint)[-1])

    assert leaf(rsa_key).severity is Severity.HIGH
    assert leaf(p384_key).severity is Severity.HIGH
    assert leaf(ec_key).severity is Severity.HIGH
    assert "off P-256" in leaf(ec_key).remediation
    assert "off P-256" not in leaf(p384_key).remediation

    weak = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    unusual = ec.generate_private_key(ec.SECP256K1())
    assert leaf(weak).severity is Severity.CRITICAL
    assert leaf(unusual).severity is Severity.CRITICAL


def test_p256_ca_in_a_chain_is_critical_with_its_own_deadline(
    public_endpoint, rsa_key, p384_key, ec_key
) -> None:
    public_endpoint.chain = [
        cert_info(rsa_key), cert_info(ec_key, ca=True), cert_info(p384_key, ca=True),
    ]  # fmt: skip
    _, _, leaf, p256, p384 = map(assess, endpoint_findings(public_endpoint))
    assert (leaf.severity, p384.severity) == (Severity.HIGH, Severity.HIGH)
    assert (p256.severity, p256.deadline) == (Severity.CRITICAL, "15 Mar 2027")
    assert "if it is publicly trusted" not in p256.reason

    public_endpoint.public_facing = False
    internal = assess(endpoint_findings(public_endpoint)[3])
    assert internal.severity is Severity.CRITICAL
    assert "if it is publicly trusted" in internal.reason


def test_p256_ca_file_is_critical_but_a_leaf_file_is_not(tmp_path: Path, ec_key) -> None:
    for name, ca in (("ca.pem", True), ("leaf.pem", False)):
        (tmp_path / name).write_bytes(make_cert(ec_key, ca=ca).public_bytes(Encoding.PEM))
    verdicts = {a.finding.location: a.severity for a in assess_all(scan_path(tmp_path))}
    assert verdicts == {"ca.pem": Severity.CRITICAL, "leaf.pem": Severity.HIGH}


def test_score_separates_endpoints_with_and_without_hybrid_mlkem(public_endpoint, p384_key) -> None:
    public_endpoint.chain = [cert_info(p384_key), cert_info(p384_key, ca=True)]
    scores = []
    for status in (PqcStatus.SUPPORTED, PqcStatus.NOT_SUPPORTED):
        public_endpoint.pqc_status = status
        scores.append(
            readiness_score(group_assets(map(assess, endpoint_findings(public_endpoint))))
        )
    assert scores[0] > 49 >= scores[1]


def test_remediation_order(public_endpoint, p384_key, ec_key) -> None:
    """Earliest deadline first; anything waiting for ML-DSA certificates last."""
    public_endpoint.pqc_status = PqcStatus.NOT_SUPPORTED
    public_endpoint.chain = [cert_info(p384_key), cert_info(ec_key, ca=True)]
    plan = remediation_plan(group_assets(map(assess, endpoint_findings(public_endpoint))))
    assert plan[0].deadline == "15 Mar 2027"
    assert "X25519MLKEM768" in plan[1].action
    assert "Track ML-DSA" in plan[-1].action


def test_report_ends_with_a_one_line_disclaimer() -> None:
    last = render_markdown(ScanResult(), []).rstrip().splitlines()[-1]
    assert "heuristic" in last and "committee recommendations" in last and "binding" in last


def test_score_is_capped_and_never_invented() -> None:
    good = [algorithm(n) for n in ("SHA-256", "SHA-384", "SHA3-256", "ML-KEM", "ML-DSA")]

    def score(*findings: Finding) -> int | None:
        return readiness_score(group_assets(map(assess, findings)))

    assert score() is None
    assert score(algorithm("AES")) is None  # only REVIEW items
    assert score(*good) == 100
    assert score(*good, algorithm("ECDSA")) == 79
    assert score(*good, algorithm("MD5")) == 49


def test_cbom_validates_against_the_official_schema(
    tmp_path: Path, validator, public_endpoint, rsa_key
) -> None:
    (tmp_path / "s.pem").write_bytes(
        make_cert(rsa_key).public_bytes(Encoding.PEM) + key_pem(rsa_key)
    )
    (tmp_path / "n.conf").write_text(
        "ssl_protocols TLSv1.2;\nssl_ciphers AES128-SHA;\ncert /etc/a.pem;\nx25519mlkem768 aes-256-xts",
        encoding="utf-8",
    )
    result = scan_path(SAMPLES).merge(scan_path(tmp_path)).merge(
        ScanResult(
            targets=["api.example.in"], endpoints=[public_endpoint],
            findings=endpoint_findings(public_endpoint),
        )
    )  # fmt: skip
    bom = build_cbom(result, assess_all(result))
    errors = [f"{list(e.path)}: {e.message[:200]}" for e in validator.iter_errors(bom)]
    assert errors == []

    assert (bom["bomFormat"], bom["specVersion"]) == ("CycloneDX", "1.6")
    crypto = [c for c in bom["components"] if c["type"] == "cryptographic-asset"]
    assert {c["cryptoProperties"]["assetType"] for c in crypto} == {
        "algorithm", "certificate", "protocol", "related-crypto-material",
    }  # fmt: skip

    refs = [c["bom-ref"] for c in bom["components"]]
    assert len(refs) == len(set(refs))
    used = {d["ref"] for d in bom["dependencies"]}
    used |= {target for d in bom["dependencies"] for target in d["dependsOn"]}
    for component in crypto:
        props = component["cryptoProperties"]
        cert = props.get("certificateProperties", {})
        used |= {v for k, v in cert.items() if k.endswith("Ref")}
        for suite in props.get("protocolProperties", {}).get("cipherSuites", []):
            used |= set(suite["algorithms"])
    assert used <= set(refs)  # no dangling references


def test_mentions_are_left_out_of_the_cbom_and_the_score() -> None:
    finding = algorithm("MD5").model_copy(update={"mention": True})
    assessments = [assess(finding)]
    assert build_cbom(ScanResult(findings=[finding]), assessments)["components"] == []
    assert readiness_score(group_assets(assessments)) is None


def test_markdown_escapes_scanned_values() -> None:
    finding = algorithm("MD5").model_copy(update={"location": "a|b<script>.js"})
    report = render_markdown(ScanResult(findings=[finding]), [assess(finding)])
    assert "a\\|b&lt;script>.js:1" in report


def test_cli_code_writes_both_outputs(tmp_path: Path) -> None:
    cbom, report = tmp_path / "out" / "cbom.json", tmp_path / "out" / "report.md"
    done = runner.invoke(
        app, ["code", str(SAMPLES), "--out-cbom", str(cbom), "--out-report", str(report)]
    )
    assert done.exit_code == 0, done.output
    assert "Quantum-readiness score" in done.output
    assert json.loads(cbom.read_text(encoding="utf-8"))["specVersion"] == "1.6"
    assert "## Executive summary" in report.read_text(encoding="utf-8")


def test_cli_full_survives_an_unreachable_host() -> None:
    args = ["full", "--path", str(SAMPLES), "--domains", "nope.invalid, bad host", "--timeout", "2"]
    done = runner.invoke(app, args)
    assert done.exit_code == 0, done.output
    assert "MD5" in done.output and "unreachable" in done.output


def test_cli_exit_codes(tmp_path: Path) -> None:
    assert runner.invoke(app, ["code", str(tmp_path / "missing")]).exit_code == 2
    assert runner.invoke(app, ["code", str(tmp_path)]).exit_code == 1  # nothing to scan
    assert runner.invoke(app, ["tls", "nope.invalid", "--timeout", "2"]).exit_code == 1


def test_curve_labels() -> None:
    assert curve_spec("prime256v1").label == "ECC (secp256r1)"
    assert curve_spec("X25519").label == "ECDH (X25519)"
