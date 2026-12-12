"""Structured report writers."""

from web_sec_checker.reporters.csv_reporter import write_csv_report
from web_sec_checker.reporters.json_reporter import write_json_report

__all__ = ["write_csv_report", "write_json_report"]
