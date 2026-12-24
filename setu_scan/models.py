"""Data models shared by the scanners, the mapper and the CBOM exporter."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field


class AssetType(StrEnum):
    """Values match CycloneDX 1.6 ``cryptoProperties.assetType``."""

    ALGORITHM = "algorithm"
    CERTIFICATE = "certificate"
    PROTOCOL = "protocol"
    KEY_MATERIAL = "related-crypto-material"


class Detector(StrEnum):
    PYTHON_AST = "python-ast"
    REGEX = "regex"
    FILE = "key-file"
    TLS = "tls-probe"
    CBOM = "imported-cbom"


class Usage(StrEnum):
    ENCRYPTION = "encryption"
    SIGNATURE = "signature"
    KEY_EXCHANGE = "key-exchange"
    KEY_GENERATION = "key-generation"
    HASH = "hash"
    MAC = "mac"
    UNSPECIFIED = "unspecified"


class Severity(StrEnum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    REVIEW = "REVIEW"
    COMPLIANT = "COMPLIANT"

    @property
    def rank(self) -> int:
        """0 is the most urgent."""
        return list(Severity).index(self)


class PqcStatus(StrEnum):
    SUPPORTED = "supported"
    NOT_SUPPORTED = "not-supported"
    SKIPPED = "skipped"  # no local OpenSSL able to offer ML-KEM
    INCONCLUSIVE = "inconclusive"  # the probe ran but did not get a clear answer


class AlgoSpec(BaseModel):
    """An algorithm plus whatever parameters could be determined."""

    model_config = ConfigDict(frozen=True)

    algorithm: str
    key_size: int | None = None
    curve: str | None = None
    mode: str | None = None
    usage: Usage = Usage.UNSPECIFIED

    @property
    def label(self) -> str:
        parts = [self.algorithm]
        if self.key_size and not self.curve:
            parts.append(str(self.key_size))
        if self.mode:
            parts.append(self.mode.upper())
        label = "-".join(parts)
        return f"{label} ({self.curve})" if self.curve else label


class CertificateInfo(BaseModel):
    subject: str
    issuer: str
    not_before: datetime | None  # an imported CBOM may leave the dates out
    not_after: datetime | None
    public_key: AlgoSpec
    signature_algorithm: str
    signature_key_algorithm: str
    signature_hash: str | None = None
    fingerprint_sha256: str
    is_ca: bool = False

    @property
    def expired(self) -> bool:
        return self.not_after is not None and self.not_after < datetime.now(timezone.utc)


class TlsEndpoint(BaseModel):
    """Result of probing one host:port."""

    host: str
    port: int
    reachable: bool = False
    error: str | None = None
    peer_ip: str | None = None
    public_facing: bool = True
    tls_version: str | None = None  # "1.3", "1.2", ...
    cipher_suite: str | None = None
    chain: list[CertificateInfo] = Field(default_factory=list)
    trusted: bool = False
    verification_error: str | None = None
    pqc_status: PqcStatus = PqcStatus.SKIPPED
    pqc_group: str | None = None
    pqc_detail: str = ""

    @property
    def address(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"{host}:{self.port}"


class Finding(BaseModel):
    """One occurrence of a cryptographic asset. Never contains key material."""

    asset_type: AssetType
    detector: Detector
    location: str  # POSIX path relative to the scan root, or host:port
    line: int | None = None
    spec: AlgoSpec
    symbol: str | None = None
    context: str | None = None
    private_key: bool = False
    mention: bool = False  # named in prose or a checksum, so not evidence of use
    is_leaf: bool = False  # TLS certificates only
    certificate: CertificateInfo | None = None
    endpoint: TlsEndpoint | None = None

    @property
    def label(self) -> str:
        if self.certificate:
            return f"X.509 {self.certificate.public_key.label} [{self.certificate.subject}]"
        if self.private_key:
            return f"{self.spec.label} private key"
        return self.spec.label

    @property
    def where(self) -> str:
        return f"{self.location}:{self.line}" if self.line else self.location


class ScanResult(BaseModel):
    targets: list[str] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    endpoints: list[TlsEndpoint] = Field(default_factory=list)
    libraries: dict[str, list[str]] = Field(default_factory=dict)  # library -> "file:line"
    files_scanned: int = 0
    paths_ignored: int = 0
    cboms_imported: int = 0
    warnings: list[str] = Field(default_factory=list)

    def merge(self, other: ScanResult) -> ScanResult:
        libraries = {k: list(v) for k, v in self.libraries.items()}
        for name, places in other.libraries.items():
            libraries.setdefault(name, []).extend(places)
        return ScanResult(
            targets=self.targets + other.targets,
            findings=self.findings + other.findings,
            endpoints=self.endpoints + other.endpoints,
            libraries=libraries,
            files_scanned=self.files_scanned + other.files_scanned,
            paths_ignored=self.paths_ignored + other.paths_ignored,
            cboms_imported=self.cboms_imported + other.cboms_imported,
            warnings=self.warnings + other.warnings,
        )


class Assessment(BaseModel):
    """A finding classified against the SETU roadmap."""

    finding: Finding
    severity: Severity
    deadline: str
    reason: str
    remediation: str
