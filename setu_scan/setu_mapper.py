"""Classify findings against the RBI Q-SAFE SETU roadmap and report the gaps."""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable
from datetime import datetime, timezone

from pydantic import BaseModel
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from setu_scan.models import (
    AlgoSpec, Assessment, AssetType, Finding, PqcStatus, ScanResult, Severity, Usage,
)  # fmt: skip

DEADLINES: dict[Severity, str] = {
    Severity.CRITICAL: "Dec 2027 - Dec 2028",
    Severity.HIGH: "Dec 2029",
    Severity.REVIEW: "Manual review",
    Severity.COMPLIANT: "None",
}
DISCLAIMER = (
    "*Disclaimer: the quantum-readiness score is a heuristic, not an RBI metric, and the RBI Q-SAFE "
    "SETU 2027-2029 milestones are currently committee recommendations rather than a binding "
    "circular.*"
)
STYLES: dict[Severity, str] = {
    Severity.CRITICAL: "bold red",
    Severity.HIGH: "yellow",
    Severity.REVIEW: "cyan",
    Severity.COMPLIANT: "green",
}
_WEIGHTS = {Severity.CRITICAL: 0.0, Severity.HIGH: 0.5, Severity.COMPLIANT: 1.0}
_CAPS = {Severity.CRITICAL: 49, Severity.HIGH: 79}

BROKEN_HASHES = {"MD2", "MD4", "MD5", "SHA-1"}
BROKEN_CIPHERS = {"DES", "3DES", "RC2", "RC4", "Blowfish", "CAST5", "IDEA"}
SAFE_HASH_PREFIXES = ("SHA-256", "SHA-384", "SHA-512", "SHA3-", "SHAKE")
PQC = {"ML-KEM", "ML-DSA", "FN-DSA", "SLH-DSA"}
QUANTUM_VULNERABLE = {
    "RSA", "ECC", "ECDSA", "ECDH", "EdDSA", "DSA", "DH", "ElGamal", "DSA/ECDSA",
}  # fmt: skip
AEAD_MODES = {"gcm", "gcm-siv", "ccm", "ocb", "siv"}

_FIX_SIGN = "Plan migration of signatures to ML-DSA (FIPS 204), behind a crypto-agile interface"
_FIX_KEX = "Move key exchange to hybrid X25519MLKEM768, or ML-KEM (FIPS 203)"
_FIX_GENERIC = (
    "Replace with ML-KEM for key establishment or ML-DSA for signatures, using hybrids in transition"
)
_FIX_CERT = "Track ML-DSA certificate availability with your CA; automate issuance to be ready"
_FIX_LEAF_KEY = "Reissue with a P-384 or RSA-3072 key, then track ML-DSA availability with your CA"
_FIX_P256_LEAF = (
    "Move the site's key off P-256 at the next renewal, as Chrome and Edge recommend (P-384 or "
    "RSA-3072), then track ML-DSA availability with your CA"
)
# Chrome, Edge, Firefox and Apple stop trusting P-256 keys in CA certificates on this date. A
# site's own P-256 key is not affected, and Chrome exempts locally trusted private PKIs.
# https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o
# https://groups.google.com/a/mozilla.org/g/dev-security-policy/c/Hz2eddjL68c
P256_CA_DEADLINE = "15 Mar 2027"
_FIX_P256_CA = "Reissue from a CA chain that uses only P-384 or RSA-3072+ CA keys"

# Public leaf keys that wait for ML-DSA certificates rather than needing action first.
_STANDARD_LEAF_CURVES = {"secp256r1", "secp384r1", "secp521r1"}

_UNINSPECTED_KEYS = {"Keystore", "Key/certificate file reference", "Key, algorithm not stated"}

_Verdict = tuple[Severity, str, str]


# --------------------------------------------------------------------------- classification


def assess(finding: Finding) -> Assessment:
    severity, reason, remediation = _verdict(finding)
    return Assessment(
        finding=finding, severity=severity, reason=reason, remediation=remediation,
        deadline=P256_CA_DEADLINE if remediation == _FIX_P256_CA else DEADLINES[severity],
    )  # fmt: skip


def assess_all(result: ScanResult) -> list[Assessment]:
    """Assess every finding, most urgent first."""
    assessments = [assess(finding) for finding in result.findings]
    return sorted(
        assessments, key=lambda a: (a.severity.rank, a.finding.location, a.finding.line or 0)
    )


def _verdict(finding: Finding) -> _Verdict:
    if finding.mention:
        return (
            Severity.REVIEW, "Only named in text or a checksum; not confirmed as use",
            "Skim these locations; no action is needed if they are documentation or UI text",
        )  # fmt: skip
    if finding.asset_type is AssetType.PROTOCOL:
        return _protocol(finding)
    if finding.asset_type is AssetType.CERTIFICATE:
        return _certificate(finding)
    if finding.private_key:
        return _private_key(finding.spec)
    if finding.spec.algorithm in _UNINSPECTED_KEYS:
        return (
            Severity.REVIEW, "Key material that could not be inspected from here",
            "Check which algorithm this key or certificate uses and add it to the inventory",
        )  # fmt: skip
    return _algorithm(finding.spec)


def _protocol(finding: Finding) -> _Verdict:
    name = finding.spec.algorithm
    if name in {"TLS 1.0", "TLS 1.1", "TLS 1.2"} or name.startswith("SSL"):
        return (
            Severity.CRITICAL, f"{name} is older than TLS 1.3 and cannot negotiate ML-KEM",
            "Enable TLS 1.3 with X25519MLKEM768 and retire older protocol versions",
        )  # fmt: skip
    if not name.startswith("TLS"):
        return (
            Severity.REVIEW, f"{name}; whether its key exchange is quantum-safe is unknown",
            "Check that the protocol negotiates a hybrid ML-KEM key exchange",
        )  # fmt: skip
    endpoint = finding.endpoint
    if name != "TLS 1.3" or endpoint is None:
        return (
            Severity.REVIEW, f"{name} in configuration; hybrid ML-KEM support is unknown",
            "Run `setu-scan tls` against the deployed endpoint to verify hybrid ML-KEM",
        )  # fmt: skip
    if endpoint.pqc_status is PqcStatus.SUPPORTED:
        return (
            Severity.COMPLIANT, "TLS 1.3 with hybrid ML-KEM key exchange",
            "None; keep hybrid groups enabled",
        )  # fmt: skip
    if endpoint.pqc_status is PqcStatus.NOT_SUPPORTED:
        fix = "Enable the X25519MLKEM768 group on the TLS terminator (OpenSSL 3.5+ or equivalent)"
        if endpoint.public_facing:
            return (
                Severity.CRITICAL,
                "Public endpoint without hybrid ML-KEM; traffic can be harvested now", fix,
            )  # fmt: skip
        return Severity.HIGH, "Internal endpoint without hybrid ML-KEM", fix
    return (
        Severity.REVIEW, "TLS 1.3 endpoint, but hybrid ML-KEM support was not determined",
        "Re-run with OpenSSL 3.5+ on PATH, or check the server's supported groups",
    )  # fmt: skip


def _weak_classically(spec: AlgoSpec) -> bool:
    if spec.key_size is None:
        return False
    if spec.curve:
        return spec.key_size < 224
    return spec.algorithm in {"RSA", "DSA", "DH", "ElGamal"} and spec.key_size < 2048


def _certificate(finding: Finding) -> _Verdict:
    info = finding.certificate
    assert info is not None
    key = info.public_key
    expiry = f"; expired {info.not_after:%Y-%m-%d}" if info.not_after and info.expired else ""
    if info.signature_hash in BROKEN_HASHES:
        return (
            Severity.CRITICAL, f"Certificate signed with {info.signature_hash}{expiry}",
            "Reissue the certificate with a SHA-256 or stronger signature",
        )  # fmt: skip
    if key.algorithm in PQC:
        if info.signature_key_algorithm in PQC:
            return Severity.COMPLIANT, f"Post-quantum certificate{expiry}", "None"
        return (
            Severity.HIGH, f"Post-quantum key, but signed with {info.signature_algorithm}{expiry}",
            "Reissue from a CA that signs with ML-DSA",
        )  # fmt: skip
    if key.algorithm not in QUANTUM_VULNERABLE:
        return (
            Severity.REVIEW, f"Unrecognised public key algorithm{expiry}",
            "Identify the certificate's public key algorithm",
        )  # fmt: skip
    if _weak_classically(key):
        return (
            Severity.CRITICAL, f"{key.label} is weak even without a quantum computer{expiry}",
            "Reissue now with at least RSA-3072 or P-256, then plan for ML-DSA",
        )  # fmt: skip
    is_ca = not finding.is_leaf if finding.endpoint else info.is_ca
    public = finding.endpoint is not None and finding.endpoint.public_facing
    if is_ca and key.curve == "secp256r1":
        scope = "" if public else " if it is publicly trusted"
        return (
            Severity.CRITICAL,
            f"P-256 CA key; major browsers distrust it from {P256_CA_DEADLINE}{scope}{expiry}",
            _FIX_P256_CA,
        )
    if finding.is_leaf and public:
        if key.algorithm != "RSA" and key.curve not in _STANDARD_LEAF_CURVES:
            return (
                Severity.CRITICAL, f"Public endpoint authenticates with {key.label}{expiry}",
                _FIX_LEAF_KEY,
            )  # fmt: skip
        if key.curve == "secp256r1":
            return (
                Severity.HIGH, f"Certificate key {key.label} is quantum-vulnerable{expiry}",
                _FIX_P256_LEAF,
            )  # fmt: skip
    return Severity.HIGH, f"Certificate key {key.label} is quantum-vulnerable{expiry}", _FIX_CERT


def _private_key(spec: AlgoSpec) -> _Verdict:
    if spec.algorithm in QUANTUM_VULNERABLE:
        return (
            Severity.CRITICAL, f"{spec.algorithm} private key stored in the codebase",
            "Rotate the key, move it to an HSM or secret store, and plan its ML-KEM/ML-DSA successor",
        )  # fmt: skip
    return (
        Severity.REVIEW, "Private key stored in the codebase; algorithm needs confirmation",
        "Rotate the key and move it to an HSM or secret store",
    )  # fmt: skip


def _algorithm(spec: AlgoSpec) -> _Verdict:
    name = spec.algorithm
    if spec.mode == "ecb":
        return (
            Severity.CRITICAL, "ECB mode leaks plaintext patterns",
            "Replace ECB with AES-256-GCM and a unique nonce per message",
        )  # fmt: skip
    if name in BROKEN_HASHES:
        return (
            Severity.CRITICAL, f"{name} is a broken hash",
            f"Replace {name} with SHA-256 or SHA-384 (for passwords, use Argon2id or scrypt)",
        )  # fmt: skip
    if name in BROKEN_CIPHERS:
        return (
            Severity.CRITICAL, f"{name} is an obsolete cipher",
            f"Replace {name} with AES-256-GCM",
        )  # fmt: skip
    if name in PQC:
        return Severity.COMPLIANT, "NIST post-quantum algorithm", "None"
    if name in QUANTUM_VULNERABLE:
        return _quantum_vulnerable(spec)
    if name == "AES":
        return _aes(spec)
    if name == "ChaCha20-Poly1305":
        return Severity.COMPLIANT, "256-bit authenticated encryption", "None"
    if name.startswith(SAFE_HASH_PREFIXES):
        return Severity.COMPLIANT, "Quantum-resistant hash", "None"
    if "pre-standard" in name:
        return (
            Severity.REVIEW, "Draft version, not interoperable with the FIPS standard",
            "Upgrade to the final FIPS 203 / FIPS 204 implementation",
        )  # fmt: skip
    return (
        Severity.REVIEW, "Not covered by the SETU mapping",
        "Review whether this algorithm is still appropriate; prefer AES-256-GCM and SHA-256+",
    )  # fmt: skip


def _quantum_vulnerable(spec: AlgoSpec) -> _Verdict:
    if _weak_classically(spec):
        return (
            Severity.CRITICAL, f"{spec.label} is weak even without a quantum computer",
            "Move to at least RSA-3072 or P-256 now, then plan the ML-KEM/ML-DSA migration",
        )  # fmt: skip
    if spec.algorithm in {"RSA", "ElGamal"} and spec.usage is Usage.ENCRYPTION:
        return (
            Severity.CRITICAL, f"{spec.algorithm} encryption protects data that can be harvested now",
            "Replace public-key encryption with ML-KEM plus AES-256-GCM",
        )  # fmt: skip
    fix = {Usage.SIGNATURE: _FIX_SIGN, Usage.KEY_EXCHANGE: _FIX_KEX}.get(spec.usage, _FIX_GENERIC)
    return Severity.HIGH, f"{spec.algorithm} is broken by Shor's algorithm", fix


def _aes(spec: AlgoSpec) -> _Verdict:
    if spec.key_size == 128:
        return (
            Severity.HIGH, "AES-128 has a reduced margin against Grover's algorithm",
            "Move to AES-256-GCM",
        )  # fmt: skip
    if spec.key_size == 256 and spec.mode in AEAD_MODES:
        return Severity.COMPLIANT, "256-bit authenticated encryption", "None"
    if spec.key_size is None:
        return (
            Severity.REVIEW, "AES key size could not be determined",
            "Confirm that the key is 256 bits and the mode is GCM",
        )  # fmt: skip
    if spec.key_size == 256 and spec.mode:
        return (
            Severity.REVIEW, f"256-bit key, but {spec.mode.upper()} is not authenticated",
            "Prefer AES-256-GCM, or confirm that a separate MAC is applied",
        )  # fmt: skip
    return (
        Severity.REVIEW, f"{spec.label} with parameters outside the SETU mapping",
        "Confirm the mode and standardise on AES-256-GCM",
    )  # fmt: skip


# --------------------------------------------------------------------------- aggregation


class AssetGroup(BaseModel):
    """The same asset with the same verdict, across all its occurrences."""

    label: str
    severity: Severity
    deadline: str
    reason: str
    remediation: str
    locations: list[str]


class Remediation(BaseModel):
    severity: Severity
    deadline: str
    action: str
    assets: list[str]
    occurrences: int


def group_assets(assessments: Iterable[Assessment]) -> list[AssetGroup]:
    groups: dict[tuple[str, Severity, str], AssetGroup] = {}
    for item in assessments:
        key = (item.finding.label, item.severity, item.reason)
        if key not in groups:
            groups[key] = AssetGroup(
                label=item.finding.label, severity=item.severity, deadline=item.deadline,
                reason=item.reason, remediation=item.remediation, locations=[],
            )  # fmt: skip
        groups[key].locations.append(item.finding.where)
    return sorted(groups.values(), key=lambda g: (g.severity.rank, -len(g.locations), g.label))


def readiness_score(groups: list[AssetGroup]) -> int | None:
    """0-100 over distinct assets, or None when nothing could be scored.

    This is a setu-scan heuristic, not an RBI metric. REVIEW items are left out, and the caps stop
    a long list of compliant assets from hiding one that is not.
    """
    scored = [group.severity for group in groups if group.severity in _WEIGHTS]
    if not scored:
        return None
    score = int(100 * sum(_WEIGHTS[severity] for severity in scored) / len(scored))
    return min([score, *(cap for severity, cap in _CAPS.items() if severity in scored)])


def remediation_plan(groups: list[AssetGroup]) -> list[Remediation]:
    plan: dict[tuple[Severity, str], Remediation] = {}
    for group in groups:
        if group.severity is Severity.COMPLIANT:
            continue
        item = plan.setdefault(
            (group.severity, group.remediation),
            Remediation(severity=group.severity, deadline=group.deadline, action=group.remediation,
                        assets=[], occurrences=0),
        )  # fmt: skip
        if group.label not in item.assets:
            item.assets.append(group.label)
        item.occurrences += len(group.locations)
    # Within a severity, the earliest deadline comes first, and work that has to wait for CAs to
    # offer ML-DSA comes last.
    return sorted(
        plan.values(),
        key=lambda r: (
            r.severity.rank, r.action != _FIX_P256_CA, r.action == _FIX_CERT, -r.occurrences,
        ),
    )  # fmt: skip


def _score_text(score: int | None) -> str:
    return "n/a" if score is None else f"{score}/100"


def _coverage(result: ScanResult) -> str:
    source = f"{result.files_scanned} files"
    if result.cboms_imported:
        source = f"{result.cboms_imported} imported CBOM(s)"
    return f"{source}, {len(result.endpoints)} endpoints"


def _due(severity: Severity) -> str:
    deadline = DEADLINES[severity]
    return "manual review" if severity is Severity.REVIEW else f"fix by {deadline}"


def _some(items: list[str], limit: int) -> str:
    unique = list(dict.fromkeys(items))
    extra = len(unique) - limit
    return ", ".join(unique[:limit]) + (f" (+{extra} more)" if extra > 0 else "")


# --------------------------------------------------------------------------- terminal report


def print_report(console: Console, result: ScanResult, assessments: list[Assessment]) -> None:
    # Text objects are used for scanned values, so "[...]" in them is not read as markup.
    groups = group_assets(assessments)
    score = readiness_score(groups)
    counts = Counter(group.severity for group in groups)
    worst = next((s for s in Severity if counts[s] and s is not Severity.REVIEW), Severity.REVIEW)

    summary = Text(f"Quantum-readiness score: {_score_text(score)}\n\n", style=STYLES[worst])
    for severity in Severity:
        due = "" if severity is Severity.COMPLIANT else f"  {_due(severity)}"
        summary.append(f"{severity.value:<10}{counts[severity]:>4}{due}\n", style=STYLES[severity])
    summary.append(
        f"\n{len(groups)} distinct assets, {len(assessments)} occurrences, "
        + _coverage(result), style="dim",
    )  # fmt: skip
    console.print(Panel(summary, title="setu-scan | RBI Q-SAFE SETU", expand=False))

    if result.endpoints:
        table = Table(title="TLS endpoints", title_justify="left")
        for column in ("Endpoint", "TLS", "Cipher suite", "Hybrid ML-KEM", "Certificate"):
            table.add_column(column, overflow="fold")
        for ep in result.endpoints:
            trust = "trusted" if ep.trusted else f"untrusted: {ep.verification_error}"
            table.add_row(
                Text(ep.address),
                Text(ep.tls_version or "-"),
                Text(ep.cipher_suite or "-"),
                Text(ep.pqc_group or ep.pqc_status.value if ep.reachable else "-"),
                Text(trust if ep.reachable else f"unreachable: {ep.error}"),
            )
        console.print(table)

    if not groups:
        console.print("No cryptographic assets found.")
    else:
        table = Table(title="Findings", title_justify="left")
        table.add_column("Severity", no_wrap=True)
        table.add_column("Asset", overflow="fold")
        table.add_column("Why", overflow="fold")
        table.add_column("Where", overflow="fold", ratio=1)
        for group in groups:
            table.add_row(
                Text(group.severity.value, style=STYLES[group.severity]), Text(group.label),
                Text(group.reason), Text(_some(group.locations, 3)),
            )  # fmt: skip
        console.print(table)

    plan = remediation_plan(groups)
    if plan:
        console.print("\nRemediation priorities", style="bold")
        grid = Table.grid(padding=(0, 2))
        grid.add_column(justify="right")
        grid.add_column(no_wrap=True)
        grid.add_column(overflow="fold")
        for number, item in enumerate(plan, 1):
            action = Text(item.action)
            if item.deadline != DEADLINES[item.severity]:
                action.append(f" (by {item.deadline})", style="bold")
            action.append("\n")
            action.append(f"{_some(item.assets, 4)}; {item.occurrences} occurrence(s)", style="dim")
            severity_cell = Text(item.severity.value, style=STYLES[item.severity])
            grid.add_row(f"{number}.", severity_cell, action)
        console.print(grid)

    skipped = [ep for ep in result.endpoints if ep.pqc_status is PqcStatus.SKIPPED and ep.reachable]
    if skipped:
        console.print(Text(f"\n{skipped[0].pqc_detail}", style="yellow"))
    if result.paths_ignored:
        console.print(
            f"\n{result.paths_ignored} path(s) excluded by .gitignore were not scanned. "
            "Local .env and key files are often among them; use --no-gitignore to include them.",
            style="dim",
        )
    if result.warnings:
        console.print(f"\nWarnings ({len(result.warnings)})", style="bold yellow")
        for warning in result.warnings[:20]:
            console.print(Text(f"  - {warning}"))
        if len(result.warnings) > 20:
            console.print(f"  ... and {len(result.warnings) - 20} more")


# --------------------------------------------------------------------------- markdown report


def _cell(value: str) -> str:
    text = " ".join(value.split()).replace("\\", "\\\\").replace("|", "\\|")
    return text.replace("<", "&lt;").replace("`", "'")


def _table(headers: list[str], rows: Iterable[list[str]]) -> list[str]:
    lines = ["| " + " | ".join(headers) + " |", "|" + " --- |" * len(headers)]
    lines += ["| " + " | ".join(_cell(cell) for cell in row) + " |" for row in rows]
    return [*lines, ""]


def render_markdown(result: ScanResult, assessments: list[Assessment]) -> str:
    groups = group_assets(assessments)
    counts = Counter(group.severity for group in groups)
    occurrences = Counter(item.severity for item in assessments)
    plan = remediation_plan(groups)
    score = readiness_score(groups)

    if not groups:
        headline = "The scan found no cryptographic assets, so readiness could not be scored."
    elif counts[Severity.CRITICAL]:
        headline = (
            f"{counts[Severity.CRITICAL]} distinct assets fall in the first migration window "
            f"({DEADLINES[Severity.CRITICAL]}) and need attention first."
        )
    elif counts[Severity.HIGH]:
        headline = (
            f"No critical gaps were found. {counts[Severity.HIGH]} distinct assets need to migrate "
            f"by {DEADLINES[Severity.HIGH]}."
        )
    elif counts[Severity.REVIEW]:
        headline = "No confirmed gaps were found, but some assets need manual review."
    else:
        headline = "Every asset found is compliant with the SETU mapping."

    if any(group.deadline == P256_CA_DEADLINE for group in groups):
        headline += (
            f" Certificate chains with a P-256 CA key are more urgent: major browsers stop "
            f"trusting them on {P256_CA_DEADLINE}."
        )

    lines = [
        "# Post-quantum readiness gap report",
        "",
        "Mapped to the RBI Q-SAFE SETU roadmap.",
        "",
        f"- **Generated:** {datetime.now(timezone.utc):%Y-%m-%d %H:%M} UTC",
        f"- **Targets:** {_cell(', '.join(result.targets)) or 'none'}",
        f"- **Coverage:** {_coverage(result)}",
        "",
        "## Executive summary",
        "",
        f"**Quantum-readiness score: {_score_text(score)}**",
        "",
        headline,
        "",
        *_table(
            ["Severity", "Fix by", "Distinct assets", "Occurrences"],
            ([s.value, DEADLINES[s], str(counts[s]), str(occurrences[s])] for s in Severity),
        ),
    ]
    if plan:
        lines += [
            "## Remediation priorities",
            "",
            *_table(
                ["#", "Severity", "Fix by", "Action", "Assets", "Occurrences"],
                (
                    [str(n), r.severity.value, r.deadline, r.action, _some(r.assets, 5),
                     str(r.occurrences)]
                    for n, r in enumerate(plan, 1)
                ),
            ),
        ]  # fmt: skip
    if result.endpoints:
        lines += [
            "## TLS endpoints",
            "",
            *_table(
                ["Endpoint", "TLS", "Cipher suite", "Hybrid ML-KEM", "Leaf certificate", "Expires"],
                (
                    [
                        ep.address,
                        ep.tls_version or "-",
                        ep.cipher_suite or "-",
                        f"{ep.pqc_status.value}: {ep.pqc_detail}" if ep.reachable
                        else f"unreachable: {ep.error}",
                        ep.chain[0].public_key.label if ep.chain else "-",
                        f"{end:%Y-%m-%d}" if ep.chain and (end := ep.chain[0].not_after) else "-",
                    ]
                    for ep in result.endpoints
                ),
            ),
        ]  # fmt: skip
    if groups:
        lines += [
            "## Findings",
            "",
            *_table(
                ["Severity", "Asset", "Why", "Where"],
                ([g.severity.value, g.label, g.reason, _some(g.locations, 10)] for g in groups),
            ),
        ]
    if result.libraries:
        lines += [
            "## Cryptographic libraries",
            "",
            *_table(
                ["Library", "Imported at"],
                ([name, _some(places, 10)] for name, places in sorted(result.libraries.items())),
            ),
        ]
    lines += [
        "## Scope and limits",
        "",
        "- Severity follows setu-scan's own mapping of the SETU milestones and is not a "
        "compliance certification.",
        "- Static analysis cannot see keys, algorithms or modes that are chosen at run time. Those "
        "appear under REVIEW where they were detected at all, and REVIEW items are not scored.",
    ]
    if result.cboms_imported:
        lines.append(
            "- Imported findings are only as complete and accurate as the tool that made the CBOM. "
            "setu-scan did not read that code itself."
        )
    if result.paths_ignored:
        lines.append(f"- {result.paths_ignored} path(s) excluded by .gitignore were not scanned.")
    lines += [f"- {_cell(warning)}" for warning in result.warnings]
    lines += ["", "---", "", DISCLAIMER]
    return "\n".join(lines) + "\n"
