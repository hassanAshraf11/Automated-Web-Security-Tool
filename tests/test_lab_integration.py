"""End-to-end integration tests against deliberately misconfigured and hardened local labs."""

from __future__ import annotations

import json
import socket
from pathlib import Path

from lab.test_apps import start_all_labs
from web_sec_checker import ScopePolicy, scan_url
from web_sec_checker.cli import main, run_scan


def _find_unused_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def test_scan_against_misconfigured_and_hardened_labs(tmp_path: Path) -> None:
    labs = start_all_labs(tmp_path / "certs")
    try:
        policy = ScopePolicy()

        # 1. Misconfigured HTTP lab
        http_report = run_scan([labs["misconfigured_http"].base_url], policy=policy)
        http_ids = {f.check_id for f in http_report.findings}
        assert "HDR-HSTS" not in http_ids  # HSTS must NOT trigger on plain HTTP
        assert {
            "HDR-CSP",
            "HDR-CLICKJACK",
            "HDR-NOSNIFF",
            "HDR-INFO-LEAK",
            "CK-SECURE",
            "CK-HTTPONLY",
            "CK-SAMESITE",
            "EP-TRACE",
            "EP-METHODS",
            "EP-ERROR-LEAK",
            "TLS-HTTPS-REDIRECT",
        }.issubset(http_ids)

        # 2. Misconfigured HTTPS lab (expired + mismatched cert + weak headers)
        weak_https_report = run_scan([labs["misconfigured_https"].base_url], policy=policy)
        weak_ids = {f.check_id for f in weak_https_report.findings}
        assert {
            "TLS-CERT-EXPIRED",
            "TLS-CERT-HOSTNAME",
            "TLS-CERT-UNTRUSTED",
            "HDR-HSTS",
            "HDR-CSP",
            "HDR-REFERRER",
            "CK-SECURE",
            "CK-HTTPONLY",
        }.issubset(weak_ids)

        # 3. Hardened HTTPS lab (only expected self-signed cert warning in local lab)
        hardened_report = scan_url(labs["hardened_https"].base_url, policy=policy)
        hardened_ids = {f.check_id for f in hardened_report.findings}
        assert hardened_ids == {"TLS-CERT-UNTRUSTED"}

        # 4. Out-of-scope redirect trap must be blocked
        trap_url = f"{labs['misconfigured_http'].base_url}/redirect-external"
        trap_report = run_scan([trap_url], policy=policy)
        assert len(trap_report.errors) == 1
        assert trap_report.errors[0].error_type == "ScopeError"

        # 5. Closed loopback port fails gracefully as ScanError
        closed_port = _find_unused_loopback_port()
        closed_report = run_scan([f"http://127.0.0.1:{closed_port}/"], policy=policy, timeout=1.5)
        assert len(closed_report.errors) == 1
        assert closed_report.errors[0].stage == "http"

        # 6. CLI invocation produces JSON & CSV reports
        out_dir = tmp_path / "reports"
        exit_code = main(
            [
                "--url",
                labs["misconfigured_http"].base_url,
                "--url",
                labs["hardened_https"].base_url,
                "--output-dir",
                str(out_dir),
                "--prefix",
                "lab_run",
            ]
        )
        assert exit_code == 0
        json_file = out_dir / "lab_run.json"
        csv_file = out_dir / "lab_run.csv"
        assert json_file.exists()
        assert csv_file.exists()
        data = json.loads(json_file.read_text(encoding="utf-8"))
        assert len(data["scan_metadata"]["targets_scanned"]) == 2
        assert data["scan_metadata"]["summary"]["total_findings"] >= 10
    finally:
        for srv in labs.values():
            srv.stop()
