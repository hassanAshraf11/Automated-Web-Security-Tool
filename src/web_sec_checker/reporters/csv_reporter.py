"""CSV report writer."""

from __future__ import annotations

import csv
from pathlib import Path

from web_sec_checker.models import ScanReport

CSV_COLUMNS = [
    "timestamp_utc",
    "target_url",
    "check_id",
    "category",
    "title",
    "finding_type",
    "severity",
    "confidence",
    "evidence",
    "remediation",
    "manual_verification_required",
    "manual_verification_note",
]


def write_csv_report(report: ScanReport, output_path: Path) -> Path:
    """Write findings to a flat CSV file suitable for tracking recurring issues."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=CSV_COLUMNS)
        writer.writeheader()
        for finding in report.findings:
            writer.writerow(
                {
                    "timestamp_utc": report.timestamp_utc,
                    "target_url": finding.target_url,
                    "check_id": finding.check_id,
                    "category": finding.category,
                    "title": finding.title,
                    "finding_type": finding.finding_type,
                    "severity": finding.severity,
                    "confidence": finding.confidence,
                    "evidence": finding.evidence,
                    "remediation": finding.remediation,
                    "manual_verification_required": str(
                        finding.manual_verification_required
                    ).lower(),
                    "manual_verification_note": finding.manual_verification_note,
                }
            )
    return output_path
