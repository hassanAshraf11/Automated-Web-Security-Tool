"""Authorized, non-destructive web security testing and reporting tool."""

__version__ = "0.1.0"

from web_sec_checker.engine import scan_url, scan_urls
from web_sec_checker.models import Finding, ScanError, ScanReport
from web_sec_checker.reporters import write_csv_report, write_json_report
from web_sec_checker.scope import ScopeError, ScopePolicy

__all__ = [
    "__version__",
    "Finding",
    "ScanError",
    "ScanReport",
    "ScopeError",
    "ScopePolicy",
    "scan_url",
    "scan_urls",
    "write_csv_report",
    "write_json_report",
]
