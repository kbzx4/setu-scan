"""Serialise findings as a CycloneDX 1.6 Cryptographic Bill of Materials."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4

from setu_scan import __version__
from setu_scan.algorithms import parse_cipher_suite
from setu_scan.models import AlgoSpec, Assessment, AssetType, Finding, ScanResult, Usage

Json = dict[str, Any]

_FUNCTIONS = {
    Usage.ENCRYPTION: ["encrypt", "decrypt"], Usage.SIGNATURE: ["sign", "verify"],
    Usage.KEY_GENERATION: ["keygen"], Usage.HASH: ["digest"], Usage.MAC: ["tag"],
}  # fmt: skip
_MODES = {"cbc", "ecb", "ccm", "gcm", "cfb", "ofb", "ctr"}
_HASH_PREFIXES = ("SHA", "MD", "BLAKE", "RIPEMD")
_QUANTUM_LEVELS: dict[tuple[str, int | None], int] = {
    ("AES", 128): 1, ("AES", 192): 3, ("AES", 256): 5, ("ChaCha20-Poly1305", None): 5,
    ("SHA-256", None): 2, ("SHA3-256", None): 2, ("SHA-384", None): 4, ("SHA3-384", None): 4,
    ("SHA-512", None): 5, ("SHA3-512", None): 5,
    ("ML-KEM", 512): 1, ("ML-KEM", 768): 3, ("ML-KEM", 1024): 5,
    ("ML-DSA", 44): 2, ("ML-DSA", 65): 3, ("ML-DSA", 87): 5,
    ("FN-DSA", 512): 1, ("FN-DSA", 1024): 5,
}  # fmt: skip
_CLASSICAL_BITS = {1024: 80, 2048: 112, 3072: 128, 4096: 152}
_QUANTUM_BROKEN = {"RSA", "ECC", "ECDSA", "ECDH", "EdDSA", "DSA", "DH", "ElGamal"}


def _primitive(spec: AlgoSpec) -> str:
    name, usage = spec.algorithm, spec.usage
    if usage is Usage.MAC:
        return "mac"
    if name == "ML-KEM" or name.startswith("Kyber"):
        return "kem"
    if name in {"ECDH", "DH"}:
        return "key-agree"
    if usage is Usage.SIGNATURE or name in {"ECDSA", "EdDSA", "DSA"}:
        return "signature"
    if name in {"RSA", "ElGamal"}:
        return "pke"
    if name.startswith("SHAKE"):
        return "xof"
    if name.startswith(_HASH_PREFIXES):
        return "hash"
    if name == "ChaCha20-Poly1305" or spec.mode in {"gcm", "ccm", "ocb", "siv", "gcm-siv"}:
        return "ae"
    if name in {"RC4", "ChaCha20", "Salsa20"}:
        return "stream-cipher"
    if usage is Usage.ENCRYPTION:
        return "block-cipher"
    return "unknown"


def _algorithm_properties(spec: AlgoSpec) -> Json:
    props: Json = {"primitive": _primitive(spec)}
    if spec.key_size and not spec.curve:
        props["parameterSetIdentifier"] = str(spec.key_size)
    if spec.curve:
        props["curve"] = spec.curve
    if spec.mode:
        props["mode"] = spec.mode if spec.mode in _MODES else "other"
    if spec.usage in _FUNCTIONS:
        props["cryptoFunctions"] = _FUNCTIONS[spec.usage]
    if spec.algorithm == "AES" and spec.key_size:
        props["classicalSecurityLevel"] = spec.key_size
    elif spec.curve and spec.key_size:
        props["classicalSecurityLevel"] = spec.key_size // 2
    elif spec.algorithm in {"RSA", "DSA", "DH"} and spec.key_size in _CLASSICAL_BITS:
        props["classicalSecurityLevel"] = _CLASSICAL_BITS[spec.key_size]
    if spec.algorithm in _QUANTUM_BROKEN:
        props["nistQuantumSecurityLevel"] = 0
    elif (level := _QUANTUM_LEVELS.get((spec.algorithm, spec.key_size))) is not None:
        props["nistQuantumSecurityLevel"] = level
    return props


def _ref(kind: str, *parts: object) -> str:
    digest = hashlib.sha256("|".join(map(str, parts)).encode()).hexdigest()[:16]
    return f"crypto/{kind}/{digest}"


class _Builder:
    def __init__(self) -> None:
        self.components: dict[str, Json] = {}
        self.dependencies: dict[str, set[str]] = {}
        self.verdicts: dict[str, Assessment] = {}

    def algorithm(self, spec: AlgoSpec) -> str:
        ref = _ref("algorithm", spec.model_dump_json())
        self._component(ref, spec.label, {
            "assetType": "algorithm", "algorithmProperties": _algorithm_properties(spec),
        })  # fmt: skip
        return ref

    def _component(self, ref: str, name: str, crypto: Json) -> None:
        self.components.setdefault(ref, {
            "type": "cryptographic-asset", "bom-ref": ref, "name": name, "cryptoProperties": crypto,
        })  # fmt: skip

    def certificate(self, finding: Finding) -> str:
        info = finding.certificate
        assert info is not None
        ref = _ref("certificate", info.fingerprint_sha256)
        key_ref = self.algorithm(info.public_key)
        family = AlgoSpec(algorithm=info.signature_key_algorithm, usage=Usage.SIGNATURE)
        signature = self.algorithm(family)
        # Name the full signature scheme, e.g. sha256WithRSAEncryption, as its own algorithm.
        scheme = _ref("algorithm", "signature", info.signature_algorithm)
        self._component(scheme, info.signature_algorithm, {
            "assetType": "algorithm", "algorithmProperties": _algorithm_properties(family),
        })  # fmt: skip
        depends = {signature}
        if info.signature_hash:
            depends.add(self.algorithm(AlgoSpec(algorithm=info.signature_hash, usage=Usage.HASH)))
        self.dependencies.setdefault(scheme, set()).update(depends)
        assert info.not_before and info.not_after  # only imported certificates lack dates
        self._component(ref, info.subject, {
            "assetType": "certificate",
            "certificateProperties": {
                "subjectName": info.subject,
                "issuerName": info.issuer,
                "notValidBefore": info.not_before.isoformat(),
                "notValidAfter": info.not_after.isoformat(),
                "signatureAlgorithmRef": scheme,
                "subjectPublicKeyRef": key_ref,
                "certificateFormat": "X.509",
            },
        })  # fmt: skip
        self.components[ref]["hashes"] = [{"alg": "SHA-256", "content": info.fingerprint_sha256}]
        self.dependencies.setdefault(ref, set()).update({scheme, key_ref})
        return ref

    def protocol(self, finding: Finding) -> str:
        endpoint = finding.endpoint
        family, _, version = finding.spec.algorithm.partition(" ")
        props: Json = {"type": "tls", "version": version if family == "TLS" else f"SSL {version}"}
        if endpoint is None:
            ref = _ref("protocol", finding.spec.algorithm)
            self._component(ref, finding.spec.algorithm, {
                "assetType": "protocol", "protocolProperties": props,
            })  # fmt: skip
            return ref
        ref = _ref("protocol", endpoint.address)
        depends = {self.algorithm(spec) for spec in parse_cipher_suite(endpoint.cipher_suite or "")}
        if endpoint.cipher_suite:
            props["cipherSuites"] = [
                {"name": endpoint.cipher_suite, "algorithms": sorted(depends)}
            ]
        if endpoint.pqc_group:
            group = AlgoSpec(algorithm=endpoint.pqc_group, usage=Usage.KEY_EXCHANGE)
            group_ref = _ref("algorithm", group.model_dump_json())
            self._component(group_ref, group.algorithm, {
                "assetType": "algorithm",
                "algorithmProperties": {
                    "primitive": "combiner",
                    "parameterSetIdentifier": group.algorithm,
                    "cryptoFunctions": ["encapsulate", "decapsulate"],
                },
            })  # fmt: skip
            depends.add(group_ref)
        self._component(ref, f"{finding.spec.algorithm} @ {endpoint.address}", {
            "assetType": "protocol", "protocolProperties": props,
        })  # fmt: skip
        self.components[ref]["properties"] = [
            {"name": "setu-scan:pqcStatus", "value": endpoint.pqc_status.value},
            {"name": "setu-scan:pqcDetail", "value": endpoint.pqc_detail},
        ]
        self.dependencies.setdefault(ref, set()).update(depends)
        return ref

    def key_material(self, finding: Finding) -> str:
        spec = finding.spec
        material: Json = {
            "type": "private-key" if finding.private_key
            else "public-key" if finding.context == "public key" else "unknown",
        }  # fmt: skip
        ref = _ref("key", finding.location, finding.line, finding.context)
        known = spec.algorithm not in {"Unknown", "Keystore", "Key/certificate file reference"}
        if known:
            material["algorithmRef"] = self.algorithm(spec)
            self.dependencies.setdefault(ref, set()).add(material["algorithmRef"])
        if spec.key_size:
            material["size"] = spec.key_size
        self._component(ref, finding.label, {
            "assetType": "related-crypto-material", "relatedCryptoMaterialProperties": material,
        })  # fmt: skip
        return ref

    def add(self, item: Assessment) -> None:
        finding = item.finding
        match finding.asset_type:
            case AssetType.CERTIFICATE:
                ref = self.certificate(finding)
            case AssetType.PROTOCOL:
                ref = self.protocol(finding)
            case AssetType.KEY_MATERIAL:
                ref = self.key_material(finding)
            case AssetType.ALGORITHM:
                ref = self.algorithm(finding.spec)

        occurrence: Json = {"location": finding.location}
        if finding.line:
            occurrence["line"] = finding.line
        if finding.symbol:
            occurrence["symbol"] = finding.symbol
        if finding.context:
            occurrence["additionalContext"] = finding.context
        evidence = self.components[ref].setdefault("evidence", {"occurrences": []})
        if occurrence not in evidence["occurrences"]:
            evidence["occurrences"].append(occurrence)

        current = self.verdicts.get(ref)
        if current is None or item.severity.rank < current.severity.rank:
            self.verdicts[ref] = item

    def finish(self) -> list[Json]:
        for ref, item in self.verdicts.items():
            self.components[ref].setdefault("properties", []).extend([
                {"name": "setu-scan:severity", "value": item.severity.value},
                {"name": "setu-scan:deadline", "value": item.deadline},
                {"name": "setu-scan:reason", "value": item.reason},
                {"name": "setu-scan:remediation", "value": item.remediation},
            ])  # fmt: skip
        return list(self.components.values())


def build_cbom(result: ScanResult, assessments: list[Assessment]) -> Json:
    builder = _Builder()
    for item in assessments:
        if not item.finding.mention:  # a bill of materials lists what is used
            builder.add(item)
    components = builder.finish()
    for name, places in sorted(result.libraries.items()):
        occurrences = []
        for place in dict.fromkeys(places):
            location, _, line = place.rpartition(":")
            occurrences.append({"location": location, "line": int(line)})
        components.append({
            "type": "library", "bom-ref": f"library/{name}", "name": name,
            "evidence": {"occurrences": occurrences},
        })  # fmt: skip
    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "tools": {
                "components": [
                    {"type": "application", "name": "setu-scan", "version": __version__}
                ]
            },
            "component": {
                "type": "application", "bom-ref": "scan-target",
                "name": ", ".join(result.targets) or "scan",
            },
        },
        "components": components,
        "dependencies": [
            {"ref": ref, "dependsOn": sorted(targets)}
            for ref, targets in builder.dependencies.items()
        ],
    }  # fmt: skip


def write_cbom(path: Path, result: ScanResult, assessments: list[Assessment]) -> None:
    document = json.dumps(build_cbom(result, assessments), indent=2, ensure_ascii=False)
    path.write_text(document + "\n", encoding="utf-8")
