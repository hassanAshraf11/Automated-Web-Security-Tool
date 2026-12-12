# System Architecture, Workflow & Input/Output Design

## 1. Architecture Overview
`web-sec-checker` is organized into five decoupled stages:

1. **CLI & Input Loader (`src/web_sec_checker/cli.py`)**
   - Accepts target URLs via `--url` or `--targets-file`, scope options (`--allowlist`, `--allow-private`), timeout, and report options (`--format`, `--output-dir`, `--prefix`, `--fail-on`).
2. **Scope & URL Guardrail (`src/web_sec_checker/scope.py`)**
   - Enforces `http`/`https` schemes, rejects embedded userinfo credentials, resolves DNS prior to connection, and verifies every resolved IP against loopback (default) or explicit allowlist/private lab rules.
3. **Non-Destructive Collector (`src/web_sec_checker/collector.py`)**
   - Executes bounded, single-request probes (`GET` primary URL with per-hop redirect scope validation, `OPTIONS`, `TRACE`, benign `404` error-page check, `/robots.txt`, and `/.well-known/security.txt`).
   - Performs a TLS socket handshake and parses the X.509 certificate with `cryptography`, plus cautious legacy TLS 1.0/1.1 probes.
4. **Modular Analyzers & Classifier (`src/web_sec_checker/analyzers/`, `classifier.py`)**
   - Independent analyzers (`headers`, `cookies`, `tls`, `endpoints`) inspect collected observations and emit `Finding` records.
   - `classifier.py` deduplicates and sorts findings deterministically by severity, target URL, and check ID.
5. **Structured Reporters (`src/web_sec_checker/reporters/`)**
   - `json_reporter.py`: Nested report containing `scan_metadata`, `findings`, and `errors`.
   - `csv_reporter.py`: Flat row-per-finding export designed for spreadsheet comparison and recurring-issue tracking.

## 2. Python Libraries Used
- **`httpx`**: Controlled HTTP requests, raw multi-value `Set-Cookie` header preservation, manual per-hop redirect inspection, and strict timeouts.
- **`cryptography`**: Robust X.509 certificate parsing (Subject, Issuer, SAN DNS/IP matching, validity timestamps).
- **Python Standard Library**: `ssl`, `socket`, `ipaddress`, `urllib.parse`, `argparse`, `dataclasses`, `json`, `csv`.
- **Development / Lab Stack**: `flask` + `werkzeug` (local misconfigured and hardened test apps) and `pytest` (unit + integration test suite).

## 3. Input & Output Formats
- **Inputs**:
  - Target URLs (`--url https://127.0.0.1:8443` or newline-delimited `--targets-file`).
  - Optional allowlist file (`--allowlist`) containing hostnames, IPs, or CIDRs.
- **Outputs**:
  - **JSON (`*.json`)**: Contains `scan_metadata` (`tool`, `version`, `timestamp_utc`, `targets_scanned`, `summary`), `findings` array, and `errors` array.
  - **CSV (`*.csv`)**: Columns `timestamp_utc, target_url, check_id, category, title, finding_type, severity, confidence, evidence, remediation, manual_verification_required, manual_verification_note`.
