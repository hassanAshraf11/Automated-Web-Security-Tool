"""Typed data models for targets, collected observations, findings, and reports."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

VALID_SEVERITIES = ("Info", "Low", "Medium", "High")
VALID_FINDING_TYPES = (
    "missing_control",
    "weak_configuration",
    "information_disclosure",
    "transport_risk",
)
VALID_CONFIDENCE = ("Confirmed", "Firm", "Tentative")


@dataclass(slots=True)
class Finding:
    """Represents a single security observation with classification and evidence."""

    target_url: str
    check_id: str
    category: str
    title: str
    finding_type: str
    severity: str
    confidence: str
    evidence: str
    remediation: str
    manual_verification_required: bool = True
    manual_verification_note: str = ""

    def __post_init__(self) -> None:
        if self.severity not in VALID_SEVERITIES:
            raise ValueError(f"Invalid severity: {self.severity}")
        if self.finding_type not in VALID_FINDING_TYPES:
            raise ValueError(f"Invalid finding_type: {self.finding_type}")
        if self.confidence not in VALID_CONFIDENCE:
            raise ValueError(f"Invalid confidence: {self.confidence}")

    def to_dict(self) -> dict[str, Any]:
        """Serialize finding into a plain dictionary."""
        return asdict(self)


@dataclass(slots=True)
class ScanError:
    """Represents a non-fatal error encountered during scope validation or collection."""

    target_url: str
    stage: str
    error_type: str
    message: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize error into a plain dictionary."""
        return asdict(self)


@dataclass(slots=True)
class HttpResponseObservation:
    """Captured HTTP response metadata and limited body excerpt."""

    requested_url: str
    final_url: str
    status_code: int
    headers: list[tuple[str, str]]
    body_snippet: str = ""
    redirect_chain: list[str] = field(default_factory=list)

    def get_header_values(self, name: str) -> list[str]:
        """Return all header values matching `name` case-insensitively."""
        target = name.lower()
        return [val for key, val in self.headers if key.lower() == target]

    def get_first_header(self, name: str) -> str | None:
        """Return the first header value matching `name` case-insensitively."""
        values = self.get_header_values(name)
        return values[0] if values else None


@dataclass(slots=True)
class TlsObservation:
    """Captured TLS handshake and X.509 certificate details."""

    host: str
    port: int
    negotiated_protocol: str | None = None
    supported_legacy_protocols: list[str] = field(default_factory=list)
    cipher_name: str | None = None
    cipher_bits: int | None = None
    cert_subject: str | None = None
    cert_issuer: str | None = None
    cert_sans: list[str] = field(default_factory=list)
    cert_not_before: str | None = None
    cert_not_after: str | None = None
    cert_is_expired: bool = False
    cert_is_not_yet_valid: bool = False
    cert_is_self_signed: bool = False
    cert_hostname_matches: bool = True
    cert_days_remaining: int | None = None
    handshake_error: str | None = None


@dataclass(slots=True)
class CollectedTargetData:
    """All non-destructive observations collected for a single target URL."""

    target_url: str
    primary_response: HttpResponseObservation | None = None
    options_response: HttpResponseObservation | None = None
    trace_response: HttpResponseObservation | None = None
    not_found_response: HttpResponseObservation | None = None
    robots_response: HttpResponseObservation | None = None
    security_txt_response: HttpResponseObservation | None = None
    tls: TlsObservation | None = None
    http_redirects_to_https: bool | None = None
    errors: list[ScanError] = field(default_factory=list)


@dataclass(slots=True)
class ScanReport:
    """Complete scan output combining metadata, findings, and errors."""

    tool: str
    version: str
    timestamp_utc: str
    targets_scanned: list[str]
    findings: list[Finding]
    errors: list[ScanError]

    def summary_counts(self) -> dict[str, int]:
        """Compute counts by severity and error count."""
        counts = {sev: 0 for sev in VALID_SEVERITIES}
        for finding in self.findings:
            counts[finding.severity] += 1
        counts["total_findings"] = len(self.findings)
        counts["errors"] = len(self.errors)
        return counts

    def to_dict(self) -> dict[str, Any]:
        """Serialize full report to JSON-compatible dictionary."""
        return {
            "scan_metadata": {
                "tool": self.tool,
                "version": self.version,
                "timestamp_utc": self.timestamp_utc,
                "targets_scanned": self.targets_scanned,
                "summary": self.summary_counts(),
            },
            "findings": [f.to_dict() for f in self.findings],
            "errors": [e.to_dict() for e in self.errors],
        }
