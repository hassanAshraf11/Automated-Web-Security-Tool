"""JSON report writer."""

from __future__ import annotations

import json
from pathlib import Path

from web_sec_checker.models import ScanReport


def write_json_report(report: ScanReport, output_path: Path) -> Path:
    """Write a formatted JSON report to `output_path`."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(
        json.dumps(report.to_dict(), indent=2) + "\n",
        encoding="utf-8",
    )
    return output_path
