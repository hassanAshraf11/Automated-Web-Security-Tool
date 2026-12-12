"""Command-line interface for web-sec-checker."""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Sequence

from web_sec_checker.classifier import SEVERITY_ORDER
from web_sec_checker.engine import scan_urls
from web_sec_checker.models import ScanReport
from web_sec_checker.reporters import write_csv_report, write_json_report
from web_sec_checker.scope import ScopePolicy


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="web-sec-checker",
        description=(
            "Authorized, non-destructive web security hygiene checker "
            "restricted to local lab targets by default."
        ),
    )
    parser.add_argument(
        "--url",
        action="append",
        default=[],
        help="Target URL to inspect (repeatable).",
    )
    parser.add_argument(
        "--targets-file",
        type=Path,
        help="Path to newline-delimited list of target URLs.",
    )
    parser.add_argument(
        "--allowlist",
        type=Path,
        help="Optional allowlist file of authorized lab hostnames, IPs, or CIDRs.",
    )
    parser.add_argument(
        "--allow-private",
        action="store_true",
        help="Allow RFC1918 private/link-local lab IP addresses in addition to loopback.",
    )
    parser.add_argument(
        "--format",
        choices=("json", "csv", "both"),
        default="both",
        help="Output report format (default: both).",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("reports"),
        help="Directory to write generated reports (default: ./reports).",
    )
    parser.add_argument(
        "--prefix",
        default="scan_report",
        help="Output filename prefix (default: scan_report).",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=5.0,
        help="Per-request and TLS socket timeout in seconds (default: 5.0).",
    )
    parser.add_argument(
        "--fail-on",
        choices=("none", "info", "low", "medium", "high"),
        default="none",
        help="Return exit code 2 if any finding meets or exceeds this severity.",
    )
    return parser


def _load_targets(urls: list[str], targets_file: Path | None) -> list[str]:
    combined = list(urls)
    if targets_file is not None:
        for line in targets_file.read_text(encoding="utf-8").splitlines():
            stripped = line.strip()
            if stripped and not stripped.startswith("#"):
                combined.append(stripped)
    # Preserve order while deduplicating exact strings
    return list(dict.fromkeys(combined))


def run_scan(
    targets: list[str],
    policy: ScopePolicy,
    timeout: float = 5.0,
) -> ScanReport:
    """Execute non-destructive collection and analysis for all target URLs."""
    return scan_urls(targets, policy=policy, timeout=timeout)


def _should_fail(report: ScanReport, fail_on: str) -> bool:
    if fail_on == "none":
        return False
    threshold = SEVERITY_ORDER[fail_on.capitalize()]
    return any(SEVERITY_ORDER[f.severity] <= threshold for f in report.findings)


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    targets = _load_targets(args.url, args.targets_file)
    if not targets:
        parser.error("Provide at least one target via --url or --targets-file.")

    if args.allowlist is not None:
        policy = ScopePolicy.from_file(args.allowlist, allow_private=args.allow_private)
    else:
        policy = ScopePolicy(allow_private=args.allow_private)

    report = run_scan(targets, policy=policy, timeout=args.timeout)

    written: list[Path] = []
    if args.format in ("json", "both"):
        written.append(
            write_json_report(report, args.output_dir / f"{args.prefix}.json")
        )
    if args.format in ("csv", "both"):
        written.append(
            write_csv_report(report, args.output_dir / f"{args.prefix}.csv")
        )

    summary = report.summary_counts()
    print(f"Targets scanned: {len(report.targets_scanned)}")
    print(
        "Findings: "
        f"High={summary['High']} Medium={summary['Medium']} "
        f"Low={summary['Low']} Info={summary['Info']} "
        f"(Errors={summary['errors']})"
    )
    for err in report.errors:
        print(f"  [ERROR:{err.stage}] {err.target_url}: {err.message}")
    for path in written:
        print(f"Report written: {path}")

    if _should_fail(report, args.fail_on):
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
