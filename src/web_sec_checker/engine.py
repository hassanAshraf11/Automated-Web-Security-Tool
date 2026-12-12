"""High-level scan orchestration helpers for programmatic reuse."""

from __future__ import annotations

import datetime as dt
from typing import Sequence

from web_sec_checker import __version__
from web_sec_checker.classifier import evaluate_target
from web_sec_checker.collector import collect_target
from web_sec_checker.models import Finding, ScanError, ScanReport
from web_sec_checker.scope import ScopePolicy


def scan_urls(
    targets: Sequence[str],
    policy: ScopePolicy | None = None,
    timeout: float = 5.0,
) -> ScanReport:
    """Execute non-destructive collection and analysis for one or more target URLs."""
    active_policy = policy or ScopePolicy()
    findings: list[Finding] = []
    errors: list[ScanError] = []
    scanned_urls: list[str] = []

    for raw_url in targets:
        collected = collect_target(raw_url, policy=active_policy, timeout=timeout)
        scanned_urls.append(collected.target_url)
        findings.extend(evaluate_target(collected))
        errors.extend(collected.errors)

    timestamp = dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()
    return ScanReport(
        tool="web-sec-checker",
        version=__version__,
        timestamp_utc=timestamp,
        targets_scanned=scanned_urls,
        findings=findings,
        errors=errors,
    )


def scan_url(
    url: str,
    policy: ScopePolicy | None = None,
    timeout: float = 5.0,
) -> ScanReport:
    """Convenience wrapper to scan a single target URL."""
    return scan_urls([url], policy=policy, timeout=timeout)
