# Web Security Checker (`web-sec-checker`)

An authorized, non-destructive Python web security testing and reporting tool. It automates repetitive security hygiene checks across HTTP security headers, cookie attributes, TLS/X.509 certificate configuration, and endpoint exposure, then exports structured **JSON** and **CSV** reports with supporting evidence, remediation guidance, and manual verification notes.

It can be used as:
- A standalone CLI script (`python3 scanner.py --url ...` or `web-sec-checker --url ...`)
- A reusable Python library (`from web_sec_checker import scan_url, scan_urls, ScopePolicy`)
- An automated CI gate (`--fail-on medium`)

---

## Table of Contents
1. [Core Design Principles](#1-core-design-principles)
2. [System Architecture & Workflow](#2-system-architecture--workflow)
3. [Project Structure](#3-project-structure)
4. [Requirements & Python Libraries](#4-requirements--python-libraries)
5. [Installation & Setup](#5-installation--setup)
6. [How to Run the Tool (CLI Reference)](#6-how-to-run-the-tool-cli-reference)
7. [Using as a Reusable Python Library](#7-using-as-a-reusable-python-library)
8. [Authorized-Lab Scope Guardrails](#8-authorized-lab-scope-guardrails)
9. [Complete Catalog of Security Checks](#9-complete-catalog-of-security-checks)
10. [Finding Classification & False-Positive Reduction](#10-finding-classification--false-positive-reduction)
11. [Input & Output Report Formats](#11-input--output-report-formats)
12. [Testing Against the Built-In Local Test Labs](#12-testing-against-the-built-in-local-test-labs)
13. [Testing Against OWASP Juice Shop (Docker)](#13-testing-against-owasp-juice-shop-docker)
14. [Running the Automated Test Suite](#14-running-the-automated-test-suite)
15. [Manual Verification & Known Limitations](#15-manual-verification--known-limitations)

---

## 1. Core Design Principles

- **Strictly Non-Destructive**: Sends only safe `GET`, `OPTIONS`, and `TRACE` requests. Never sends XSS/SQLi exploit payloads, brute-force wordlists, or state-changing `POST`/`PUT`/`DELETE` requests.
- **Authorized-Lab Restricted by Default**: Blocks scanning of public internet hosts unless explicitly allowlisted, and re-validates every HTTP redirect hop so an in-scope target cannot redirect the scanner out of scope.
- **Distinguishes Missing Controls from Exploits**: Separates defense-in-depth gaps (`missing_control`) from observed misconfigurations (`weak_configuration`, `transport_risk`, `information_disclosure`) and flags findings that require manual verification before claiming exploitability.
- **Evidence-First & Sensitive-Data Safe**: Every finding includes concrete observed evidence, while cookie values in `Set-Cookie` headers are automatically masked as `[REDACTED]`.

---

## 2. System Architecture & Workflow

```text
  [CLI / Python API / Target List]
          |
          v
  [Scope & URL Validator] ---> Out-of-scope / invalid ---> [ScanError recorded, skipped]
          |
     (In-scope lab)
          v
  [Non-Destructive Collector]
    - GET primary URL (per-hop redirect scope check)
    - Optional HTTP->HTTPS redirect check
    - OPTIONS, TRACE, benign 404 probe, /robots.txt, /.well-known/security.txt
    - TLS socket handshake + X.509 cert parse + legacy TLS 1.0/1.1 probe
          |
          v
  [Modular Analyzers]
    - headers.py   (security headers, CORS, & banner leaks)
    - cookies.py   (Secure, HttpOnly, SameSite)
    - tls.py       (protocols, ciphers, cert validity/SAN/trust)
    - endpoints.py (TRACE, OPTIONS Allow, 404 stack traces, security.txt)
          |
          v
  [Classifier & Deduplicator] (severity sorting & deduplication)
          |
          +---> [JSON Reporter] (nested metadata + summary + findings + errors)
          +---> [CSV Reporter]  (flat spreadsheet-ready findings table)
```

---

## 3. Project Structure

```text
web-sec-checker/
├── .github/workflows/ci.yml                 # GitHub Actions CI across Python 3.11–3.13
├── .gitignore
├── LICENSE                                  # MIT License
├── pyproject.toml                           # Package metadata, dependencies, CLI entrypoint
├── requirements.txt                         # Runtime dependencies
├── requirements-dev.txt                     # Runtime + local lab & test dependencies
├── docker-compose.yml                       # Optional OWASP Juice Shop lab (127.0.0.1:3000)
├── scanner.py                               # Direct CLI script entrypoint (`python3 scanner.py`)
├── README.md                                # Complete project documentation (this file)
├── docs/
│   ├── architecture.md                      # Architecture, libraries, and I/O format spec
│   ├── classification_rules.md              # Finding taxonomy and false-positive rules
│   └── manual_verification_and_limitations.md # Manual verification guide & tool limits
├── examples/
│   ├── targets.txt.example                  # Sample --targets-file template
│   └── allowlist.txt.example                # Sample --allowlist template
├── src/web_sec_checker/
│   ├── __init__.py                          # Public reusable library exports
│   ├── engine.py                            # High-level scan_url() / scan_urls() API
│   ├── cli.py                               # CLI flags, scan runner, exit codes
│   ├── models.py                            # Finding, ScanError, TlsObservation, ScanReport dataclasses
│   ├── scope.py                             # ScopePolicy & validate_target_url guardrails
│   ├── collector.py                         # Non-destructive HTTP & TLS observation collector
│   ├── classifier.py                        # Analyzer orchestration, deduplication, sorting
│   ├── analyzers/
│   │   ├── __init__.py
│   │   ├── headers.py                       # HTTP security headers, CORS, banner disclosure
│   │   ├── cookies.py                       # Set-Cookie attribute analysis & redaction
│   │   ├── tls.py                           # TLS protocol, cipher, cert, HTTPS redirect checks
│   │   └── endpoints.py                     # HTTP methods, 404 debug leaks, security.txt
│   └── reporters/
│       ├── __init__.py
│       ├── json_reporter.py                 # Structured JSON report writer
│       └── csv_reporter.py                  # Flat CSV report writer
├── lab/
│   ├── __init__.py
│   ├── cert_gen.py                          # Ephemeral X.509 cert generator (valid/expired/mismatched)
│   └── test_apps.py                         # 3 local Flask/Werkzeug lab apps + redirect trap
├── tests/
│   ├── test_scope.py                        # Scope guardrail unit tests
│   ├── test_analyzers.py                    # Analyzer & false-positive unit tests
│   ├── test_reporters.py                    # JSON & CSV reporter tests
│   └── test_lab_integration.py              # End-to-end integration tests against local labs
└── samples/
    ├── sample_report.json                   # Sample JSON generated from the 3 local lab apps
    ├── sample_report.csv                    # Sample CSV generated from the 3 local lab apps
    ├── juice_shop_scan.json                 # Sample JSON from scanning OWASP Juice Shop
    └── juice_shop_scan.csv                  # Sample CSV from scanning OWASP Juice Shop
```

---

## 4. Requirements & Python Libraries

- **Python**: `3.11+` (tested on Python `3.14.4`, CI configured for `3.11`, `3.12`, `3.13`)
- **Runtime Dependencies** (`requirements.txt`):
  - `httpx >= 0.27.0` — HTTP client with raw multi-value header access, manual redirect inspection, and strict timeouts.
  - `cryptography >= 42.0.0` — X.509 certificate parsing (Subject, Issuer, SAN DNS/IP matching, validity dates) and lab certificate generation.
- **Standard Library**: `ssl`, `socket`, `ipaddress`, `urllib.parse`, `argparse`, `dataclasses`, `json`, `csv`, `datetime`, `re`, `fnmatch`, `warnings`.
- **Dev / Local Lab Dependencies** (`requirements-dev.txt` / `[project.optional-dependencies].dev`):
  - `flask >= 3.0.0` (with `werkzeug`) — Local misconfigured and hardened test web applications.
  - `pytest >= 8.0.0` — Unit and integration test suite.

---

## 5. Installation & Setup

```bash
git clone <your-repo-url>
cd web-sec-checker

# Create and activate a virtual environment
python3 -m venv .venv
source .venv/bin/activate

# Install package + dev/lab dependencies
pip install -e ".[dev]"
# Or using requirements files:
# pip install -r requirements-dev.txt
```

Once installed, you can invoke either `web-sec-checker ...` or `python3 scanner.py ...`.

---

## 6. How to Run the Tool (CLI Reference)

### Basic Usage
```bash
# Run directly with python3
python3 scanner.py --url http://127.0.0.1:3000

# Or using the installed console script
web-sec-checker --url http://127.0.0.1:3000

# Scan multiple targets with custom prefix and output directory
python3 scanner.py \
  --url http://127.0.0.1:8081 \
  --url https://127.0.0.1:8443 \
  --output-dir reports \
  --prefix my_scan

# Scan targets listed in a file (see examples/targets.txt.example)
python3 scanner.py --targets-file examples/targets.txt.example --format json
```

### All CLI Flags
| Flag | Default | Description |
| :--- | :--- | :--- |
| `--url <URL>` | `[]` | Target URL to scan (repeatable). |
| `--targets-file <PATH>` | `None` | Newline-delimited file of target URLs (`#` comments ignored). |
| `--allowlist <PATH>` | `None` | File of authorized lab hostnames, IPs, or CIDRs (`#` comments ignored). |
| `--allow-private` | `False` | Permit RFC1918 private and link-local IPs in addition to loopback. |
| `--format {json,csv,both}` | `both` | Output report format. |
| `--output-dir <DIR>` | `reports` | Directory where report files are written. |
| `--prefix <NAME>` | `scan_report` | Output filename prefix (`<prefix>.json` / `<prefix>.csv`). |
| `--timeout <SECONDS>` | `5.0` | Timeout for HTTP requests and TLS socket connections. |
| `--fail-on {none,info,low,medium,high}` | `none` | Exit with code `2` if any finding meets or exceeds this severity (useful in CI). |

### Exit Codes
- `0`: Scan completed (and `--fail-on` threshold was not met, or `--fail-on none`).
- `2`: Invalid CLI arguments, or `--fail-on` severity threshold triggered.

---

## 7. Using as a Reusable Python Library

`web-sec-checker` can be imported directly into your own Python scripts, test suites, or CI pipelines:

```python
from pathlib import Path
from web_sec_checker import (
    ScopePolicy,
    scan_url,
    scan_urls,
    write_csv_report,
    write_json_report,
)

# Default policy restricts targets to loopback (localhost / 127.0.0.1 / ::1)
report = scan_url("http://127.0.0.1:3000")
print(report.summary_counts())

# Custom allowlist policy for an internal Docker/VM lab
lab_policy = ScopePolicy.from_entries(["10.10.0.0/16", "192.168.56.10"], allow_private=True)
multi_report = scan_urls(
    ["http://127.0.0.1:8081", "https://127.0.0.1:8443"],
    policy=ScopePolicy(),
    timeout=5.0,
)

write_json_report(multi_report, Path("reports/custom.json"))
write_csv_report(multi_report, Path("reports/custom.csv"))
```

---

## 8. Authorized-Lab Scope Guardrails

Implemented in [`src/web_sec_checker/scope.py`](src/web_sec_checker/scope.py) and enforced in [`src/web_sec_checker/collector.py`](src/web_sec_checker/collector.py):

1. **Scheme Restriction**: Only `http://` and `https://` URLs are allowed (`file://`, `ftp://`, etc. are rejected).
2. **No Embedded Credentials**: URLs containing `user:pass@host` are rejected.
3. **DNS-First IP Verification**: Before any socket or HTTP connection is made, the hostname is resolved and **every** returned IP address is checked:
   - **Default policy**: Only loopback addresses (`127.0.0.0/8`, `::1`, e.g., `localhost`, `127.0.0.1`) are allowed.
   - **With `--allow-private`**: Also permits RFC1918 private ranges (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) and link-local addresses.
   - **With `--allowlist <file>`**: Permits explicit IPs/CIDRs listed in the file, plus listed hostnames that resolve to private/link-local/loopback IPs. See [`examples/allowlist.txt.example`](examples/allowlist.txt.example).
4. **Per-Hop Redirect Validation**: Automatic redirects are disabled in `httpx`; every `30x Location` target (up to 5 hops) is re-validated via `validate_target_url()` before following. An in-scope URL redirecting to an external domain (e.g., `https://example.com/`) is aborted and logged as a `ScopeError`.

---

## 9. Complete Catalog of Security Checks

### HTTP Headers (`analyzers/headers.py`)
| Check ID | What It Checks | Severity | Finding Type |
| :--- | :--- | :--- | :--- |
| `HDR-HSTS` | Missing `Strict-Transport-Security` or `max-age < 15552000` (HTTPS only) | Low | `missing_control` / `weak_configuration` |
| `HDR-CSP` | Missing `Content-Security-Policy`, or `default-src`/`script-src` using `'unsafe-inline'`, `'unsafe-eval'`, or `*` | Low / Medium | `missing_control` / `weak_configuration` |
| `HDR-CLICKJACK` | Missing `X-Frame-Options` (`DENY`/`SAMEORIGIN`) when CSP `frame-ancestors` is absent, or invalid XFO value | Low | `missing_control` / `weak_configuration` |
| `HDR-NOSNIFF` | Missing `X-Content-Type-Options` or value other than `nosniff` | Low | `missing_control` / `weak_configuration` |
| `HDR-REFERRER` | Missing `Referrer-Policy` (`Info`), or `unsafe-url` / `no-referrer-when-downgrade` (`Low`) | Info / Low | `missing_control` / `weak_configuration` |
| `HDR-PERMS` | Missing `Permissions-Policy` (notes if deprecated `Feature-Policy` is used instead) | Info | `missing_control` |
| `HDR-CORS-WILDCARD` | `Access-Control-Allow-Origin: *` (and notes `Access-Control-Allow-Credentials` if present) | Low | `weak_configuration` |
| `HDR-INFO-LEAK` | Versioned `Server` banner (e.g., `Werkzeug/3.1.9`) or `X-Powered-By` / `X-AspNet-Version` / `X-AspNetMvc-Version` | Info | `information_disclosure` |

### Cookie Attributes (`analyzers/cookies.py`)
Inspects every `Set-Cookie` header (preserving multiple cookies) and redacts cookie values (`cookie_name=[REDACTED]`):
| Check ID | What It Checks | Severity | Finding Type |
| :--- | :--- | :--- | :--- |
| `CK-SECURE` | Missing `Secure` flag (`Medium` on HTTPS or session-like names such as `sess`/`sid`/`auth`/`token`/`jwt`/`login`; `Low` otherwise) | Low / Medium | `weak_configuration` |
| `CK-HTTPONLY` | Missing `HttpOnly` flag (`Medium` for session-like cookie names; `Low` otherwise) | Low / Medium | `weak_configuration` |
| `CK-SAMESITE` | Missing `SameSite` attribute (`Low`), or `SameSite=None` without `Secure` (`Medium`) | Low / Medium | `weak_configuration` |

### TLS, Certificates & HTTPS Redirection (`analyzers/tls.py`)
| Check ID | What It Checks | Severity | Finding Type |
| :--- | :--- | :--- | :--- |
| `TLS-HTTPS-REDIRECT` | Cleartext `http://` URL failing to redirect to `https://` | Medium | `transport_risk` |
| `TLS-PROTO` | Accepted legacy TLS 1.0 / TLS 1.1 (or SSLv2/SSLv3) protocol versions | Medium / High | `weak_configuration` |
| `TLS-CIPHER` | Weak negotiated cipher (`NULL`, `EXPORT`, `RC4`, `DES`, `3DES`, `MD5`, `ANON`, or `< 128` bits) | Medium / High | `weak_configuration` |
| `TLS-CERT-EXPIRED` | Certificate `not_valid_after` is in the past | High | `transport_risk` |
| `TLS-CERT-NOT-YET-VALID` | Certificate `not_valid_before` is in the future | Medium | `transport_risk` |
| `TLS-CERT-EXPIRING` | Certificate expires within 30 days | Low | `weak_configuration` |
| `TLS-CERT-HOSTNAME` | Target hostname/IP does not match certificate SANs (or fallback CN) | High | `transport_risk` |
| `TLS-CERT-UNTRUSTED` | Self-signed certificate or chain rejected by system CA store | Medium | `transport_risk` |

### Endpoints & Error Hygiene (`analyzers/endpoints.py`)
| Check ID | What It Checks | Severity | Finding Type |
| :--- | :--- | :--- | :--- |
| `EP-TRACE` | `TRACE` returns `200` echoing request / `message/http`, or `OPTIONS Allow` lists `TRACE` | Low | `weak_configuration` |
| `EP-METHODS` | `OPTIONS Allow` advertises `PUT`, `DELETE`, or `CONNECT` | Info | `weak_configuration` |
| `EP-ERROR-LEAK` | Stack trace / debug page signatures (Python, Werkzeug, Django, ASP.NET, Java, PHP) in `404` probe or primary response | Medium | `information_disclosure` |
| `EP-SECURITY-TXT` | `GET /.well-known/security.txt` does not return `200` | Info | `missing_control` |

---

## 10. Finding Classification & False-Positive Reduction

Every finding records:
- **`finding_type`**: `missing_control` | `weak_configuration` | `information_disclosure` | `transport_risk`
- **`severity`**: `Info` | `Low` | `Medium` | `High`
- **`confidence`**: `Confirmed` | `Firm` | `Tentative`
- **`manual_verification_required`** (`true`/`false`) and **`manual_verification_note`**

Built-in false-positive reductions:
- **No HSTS on HTTP**: `HDR-HSTS` is skipped on plain `http://` responses (RFC 6797); `TLS-HTTPS-REDIRECT` captures the missing HTTPS enforcement instead.
- **CSP `frame-ancestors` supersedes `X-Frame-Options`**: `HDR-CLICKJACK` does not fire when CSP defines a valid `frame-ancestors` directive (without `*`).
- **Non-versioned `Server` headers ignored**: `Server: hardened-lab` is not flagged by `HDR-INFO-LEAK`, whereas `Server: Werkzeug/3.1.9 Python/3.14.4` is.
- **Connection/TLS errors separated**: Unreachable ports, timeouts, TLS handshake failures, and scope blocks are placed in `errors[]` (`ScanError`) instead of producing fabricated findings.

See [`docs/classification_rules.md`](docs/classification_rules.md) for the full rule matrix.

---

## 11. Input & Output Report Formats

### JSON Report Structure (`*.json`)
```json
{
  "scan_metadata": {
    "tool": "web-sec-checker",
    "version": "0.1.0",
    "timestamp_utc": "2026-12-11T23:14:25+00:00",
    "targets_scanned": ["http://127.0.0.1:3000/"],
    "summary": {
      "Info": 2,
      "Low": 2,
      "Medium": 1,
      "High": 0,
      "total_findings": 5,
      "errors": 0
    }
  },
  "findings": [
    {
      "target_url": "http://127.0.0.1:3000/",
      "check_id": "TLS-HTTPS-REDIRECT",
      "category": "tls",
      "title": "HTTP Endpoint Does Not Redirect to HTTPS",
      "finding_type": "transport_risk",
      "severity": "Medium",
      "confidence": "Confirmed",
      "evidence": "HTTP request to http://127.0.0.1:3000/ remained on cleartext HTTP (final URL: http://127.0.0.1:3000/).",
      "remediation": "Configure a permanent 301/308 redirect from HTTP to HTTPS and enable HSTS.",
      "manual_verification_required": true,
      "manual_verification_note": "Confirm whether an HTTPS listener exists for this service in the deployment environment."
    }
  ],
  "errors": []
}
```

### CSV Report Columns (`*.csv`)
`timestamp_utc, target_url, check_id, category, title, finding_type, severity, confidence, evidence, remediation, manual_verification_required, manual_verification_note`

---

## 12. Testing Against the Built-In Local Test Labs

The project includes 3 local Flask/Werkzeug servers in [`lab/test_apps.py`](lab/test_apps.py) with dynamically generated certificates from [`lab/cert_gen.py`](lab/cert_gen.py):

1. **`misconfigured_http`** (default `:8081`): Missing security headers, `X-Powered-By` + Werkzeug version banner, insecure `session_id` and `prefs` (`SameSite=None` without `Secure`) cookies, `TRACE` enabled, `OPTIONS` exposing `DELETE`, Python/Werkzeug traceback on 404, and an `/redirect-external` route to test out-of-scope redirect blocking.
2. **`misconfigured_https`** (default `:8443`): Expired + hostname-mismatched self-signed certificate, weak HSTS (`max-age=60`), permissive CSP (`'unsafe-inline'`), `Referrer-Policy: unsafe-url`, and insecure `auth_token` cookie.
3. **`hardened_https`** (default `:8444`): Valid SAN self-signed cert, strong HSTS, CSP with `frame-ancestors 'none'` (intentionally omitting `X-Frame-Options` to verify zero false positives), `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy`, stripped `Server` version, `Secure; HttpOnly; SameSite=Strict` cookie, clean 404, and `/.well-known/security.txt`.

**Terminal 1 — Start the lab servers:**
```bash
python3 lab/test_apps.py --http-port 8081 --weak-https-port 8443 --hardened-https-port 8444
```

**Terminal 2 — Scan all 3 lab apps:**
```bash
python3 scanner.py \
  --url http://127.0.0.1:8081 \
  --url https://127.0.0.1:8443 \
  --url https://127.0.0.1:8444 \
  --output-dir reports \
  --prefix lab_scan
```

Pre-generated reference outputs from scanning these 3 labs are saved in [`samples/sample_report.json`](samples/sample_report.json) and [`samples/sample_report.csv`](samples/sample_report.csv).

---

## 13. Testing Against OWASP Juice Shop (Docker)

Use the included [`docker-compose.yml`](docker-compose.yml) to launch OWASP Juice Shop bound strictly to `127.0.0.1:3000`:

```bash
# Start Juice Shop locally on 127.0.0.1:3000
docker compose up -d

# Scan both the SPA root and a REST API endpoint
python3 scanner.py \
  --url http://127.0.0.1:3000 \
  --url http://127.0.0.1:3000/rest/admin/application-version \
  --output-dir reports \
  --prefix juice_shop_scan

# Tear down the container when finished
docker compose down
```

Reference outputs from scanning `bkimminich/juice-shop:latest` are committed in [`samples/juice_shop_scan.json`](samples/juice_shop_scan.json) and [`samples/juice_shop_scan.csv`](samples/juice_shop_scan.csv) (`Targets scanned: 2`, `Findings: High=0 Medium=2 Low=4 Info=4 (Errors=0)`).

---

## 14. Running the Automated Test Suite

```bash
python3 -m pytest -v
```

What the 15 tests verify:
- [`tests/test_scope.py`](tests/test_scope.py): Loopback defaults, scheme/credential rejections, public IP blocks, `--allow-private` and CIDR allowlists.
- [`tests/test_analyzers.py`](tests/test_analyzers.py): Header rules (HSTS/HTTP skip, CSP `frame-ancestors` suppression, weak CSP, CORS wildcard), cookie `[REDACTED]` masking, TLS legacy/weak cipher/expired/mismatch checks, and endpoint TRACE/stack-trace checks.
- [`tests/test_reporters.py`](tests/test_reporters.py): JSON metadata/summary/error structure and CSV column formatting.
- [`tests/test_lab_integration.py`](tests/test_lab_integration.py): Full live scan against all 3 local lab servers, public `scan_url` API, redirect-trap `ScopeError` enforcement, unreachable closed-port error handling, and end-to-end CLI JSON/CSV output.

---

## 15. Manual Verification & Known Limitations

- **Single-URL / Unauthenticated Scope**: Inspects provided URLs and well-known endpoints without crawling authenticated flows or JavaScript-rendered SPA routes (e.g., an SPA may return `200 OK` on unknown paths instead of `404`).
- **Host OpenSSL Policy**: Legacy TLS 1.0/1.1 probing depends on the host OS OpenSSL policy; distributions that disable TLS 1.0/1.1 system-wide prevent handshaking those protocols.
- **Negotiated Cipher Only**: Python's `ssl` module inspects the single negotiated cipher suite rather than enumerating every weak cipher suite a server might accept.
- **Control Gap != Proven Exploit**: Missing headers (`CSP`, `X-Frame-Options`, `Permissions-Policy`) or cookie flags require manual testing to confirm actual exploitability. See [`docs/manual_verification_and_limitations.md`](docs/manual_verification_and_limitations.md) for the complete verification checklist.
