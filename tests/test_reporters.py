"""Tests for JSON and CSV report generation."""

from __future__ import annotations

import csv
import json
from pathlib import Path

from web_sec_checker.models import Finding, ScanError, ScanReport
from web_sec_checker.reporters import write_csv_report, write_json_report


def test_json_and_csv_reporters(tmp_path: Path) -> None:
    report = ScanReport(
        tool="web-sec-checker",
        version="0.1.0",
        timestamp_utc="2026-12-12T00:00:00+00:00",
        targets_scanned=["https://127.0.0.1:8443/"],
        findings=[
            Finding(
                target_url="https://127.0.0.1:8443/",
                check_id="CK-HTTPONLY",
                category="cookies",
                title="Cookie 'sid' Missing HttpOnly Attribute",
                finding_type="weak_configuration",
                severity="Medium",
                confidence="Confirmed",
                evidence="Set-Cookie: sid=[REDACTED]; Secure",
                remediation="Add HttpOnly.",
                manual_verification_required=True,
                manual_verification_note="Check XSS surface.",
            )
        ],
        errors=[
            ScanError(
                target_url="https://8.8.8.8/",
                stage="scope",
                error_type="ScopeError",
                message="Unauthorized IP",
            )
        ],
    )

    json_path = write_json_report(report, tmp_path / "out.json")
    csv_path = write_csv_report(report, tmp_path / "out.csv")

    parsed = json.loads(json_path.read_text(encoding="utf-8"))
    assert parsed["scan_metadata"]["summary"]["Medium"] == 1
    assert parsed["scan_metadata"]["summary"]["errors"] == 1
    assert parsed["findings"][0]["check_id"] == "CK-HTTPONLY"
    assert parsed["errors"][0]["error_type"] == "ScopeError"

    with csv_path.open("r", encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    assert len(rows) == 1
    assert rows[0]["check_id"] == "CK-HTTPONLY"
    assert rows[0]["severity"] == "Medium"
    assert rows[0]["manual_verification_required"] == "true"
