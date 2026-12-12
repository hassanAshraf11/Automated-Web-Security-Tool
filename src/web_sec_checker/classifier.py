"""Finding aggregation, deduplication, and deterministic sorting."""

from __future__ import annotations

from web_sec_checker.analyzers import (
    analyze_cookies,
    analyze_endpoints,
    analyze_headers,
    analyze_tls,
)
from web_sec_checker.models import CollectedTargetData, Finding

SEVERITY_ORDER = {"High": 0, "Medium": 1, "Low": 2, "Info": 3}


def evaluate_target(data: CollectedTargetData) -> list[Finding]:
    """Run all analyzers against collected target data and deduplicate findings."""
    raw_findings: list[Finding] = []
    raw_findings.extend(analyze_headers(data))
    raw_findings.extend(analyze_cookies(data))
    raw_findings.extend(analyze_tls(data))
    raw_findings.extend(analyze_endpoints(data))

    deduped: list[Finding] = []
    seen: set[tuple[str, str, str, str]] = set()
    for finding in raw_findings:
        key = (finding.target_url, finding.check_id, finding.title, finding.evidence)
        if key not in seen:
            seen.add(key)
            deduped.append(finding)

    deduped.sort(
        key=lambda f: (
            SEVERITY_ORDER.get(f.severity, 99),
            f.target_url,
            f.check_id,
            f.title,
        )
    )
    return deduped
