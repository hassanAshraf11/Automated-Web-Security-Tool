"""Non-destructive endpoint, HTTP method, and error-page verbosity analyzer."""

from __future__ import annotations

import re

from web_sec_checker.models import CollectedTargetData, Finding

TRACE_ERROR_SIGNATURES: list[tuple[str, re.Pattern[str]]] = [
    ("Python Traceback", re.compile(r"Traceback \(most recent call last\):")),
    ("Werkzeug Interactive/Debug", re.compile(r"Werkzeug Debugger|werkzeug\.debug", re.IGNORECASE)),
    ("Django Debug Page", re.compile(r"DJANGO_SETTINGS_MODULE|You're seeing this error because you have <code>DEBUG = True</code>")),
    ("ASP.NET Stack Trace", re.compile(r"Server Error in '/' Application|System\.Web\.HttpException")),
    ("Java Stack Trace", re.compile(r"java\.lang\.\w+Exception|org\.springframework\.\w+")),
    ("PHP Fatal/Warning with Path", re.compile(r"(?:Fatal error|Warning):.+in\s+/\S+\.php\s+on line\s+\d+")),
]

RISKY_ALLOW_METHODS = frozenset({"PUT", "DELETE", "CONNECT"})


def _find_stack_trace_match(body: str) -> tuple[str, str] | None:
    for label, pattern in TRACE_ERROR_SIGNATURES:
        match = pattern.search(body)
        if match:
            start = max(0, match.start() - 20)
            end = min(len(body), match.end() + 80)
            excerpt = body[start:end].replace("\r", " ").replace("\n", " ").strip()
            return label, excerpt
    return None


def analyze_endpoints(data: CollectedTargetData) -> list[Finding]:
    """Analyze safe HTTP method exposure, verbose error pages, and security.txt posture."""
    findings: list[Finding] = []
    target = data.primary_response.final_url if data.primary_response else data.target_url

    # 1. TRACE method check
    trace_resp = data.trace_response
    options_resp = data.options_response
    allow_methods: set[str] = set()
    if options_resp and options_resp.get_first_header("Allow"):
        allow_raw = options_resp.get_first_header("Allow") or ""
        allow_methods = {m.strip().upper() for m in allow_raw.split(",") if m.strip()}

    trace_echoed = (
        trace_resp is not None
        and trace_resp.status_code == 200
        and (
            "trace" in trace_resp.body_snippet.lower()
            or "message/http" in (trace_resp.get_first_header("Content-Type") or "").lower()
        )
    )
    if trace_echoed or "TRACE" in allow_methods:
        evidence = (
            f"TRACE returned HTTP {trace_resp.status_code}"
            if trace_echoed and trace_resp is not None
            else f"OPTIONS Allow header advertised TRACE: {options_resp.get_first_header('Allow') if options_resp else ''}"
        )
        findings.append(
            Finding(
                target_url=target,
                check_id="EP-TRACE",
                category="endpoints",
                title="HTTP TRACE Method Enabled",
                finding_type="weak_configuration",
                severity="Low",
                confidence="Confirmed",
                evidence=evidence,
                remediation="Disable the HTTP TRACE method at the web server or reverse proxy.",
                manual_verification_required=True,
                manual_verification_note="Modern browsers block TRACE via XHR/Fetch; verify proxy/client exposure before escalating.",
            )
        )

    exposed_risky_methods = sorted(allow_methods & RISKY_ALLOW_METHODS)
    if exposed_risky_methods:
        findings.append(
            Finding(
                target_url=target,
                check_id="EP-METHODS",
                category="endpoints",
                title="Potentially Sensitive HTTP Methods Advertised in OPTIONS",
                finding_type="weak_configuration",
                severity="Info",
                confidence="Firm",
                evidence=f"OPTIONS Allow header returned: {', '.join(exposed_risky_methods)}",
                remediation="Restrict Allow methods to only those required by the endpoint and enforce authentication/authorization.",
                manual_verification_required=True,
                manual_verification_note="OPTIONS Allow alone does not prove unauthenticated modification; manually verify authorization on those methods.",
            )
        )

    # 2. Verbose error / stack trace check (404 probe and primary 5xx)
    for label_source, resp in (
        ("404 probe", data.not_found_response),
        ("primary response", data.primary_response),
    ):
        if resp is None or not resp.body_snippet:
            continue
        matched = _find_stack_trace_match(resp.body_snippet)
        if matched:
            sig_name, excerpt = matched
            findings.append(
                Finding(
                    target_url=resp.final_url,
                    check_id="EP-ERROR-LEAK",
                    category="endpoints",
                    title=f"Verbose Error / Debug Information Disclosed ({sig_name})",
                    finding_type="information_disclosure",
                    severity="Medium",
                    confidence="Confirmed",
                    evidence=f"Observed in {label_source} (HTTP {resp.status_code}): {excerpt}",
                    remediation="Disable debug mode in production and serve generic error pages while logging details server-side.",
                    manual_verification_required=True,
                    manual_verification_note="Verify whether debug console features or internal file paths expose further attack surface.",
                )
            )
            break

    # 3. security.txt informational hygiene
    sec_txt = data.security_txt_response
    if sec_txt is not None and sec_txt.status_code != 200:
        findings.append(
            Finding(
                target_url=sec_txt.requested_url,
                check_id="EP-SECURITY-TXT",
                category="endpoints",
                title="Missing /.well-known/security.txt File",
                finding_type="missing_control",
                severity="Info",
                confidence="Confirmed",
                evidence=f"GET {sec_txt.requested_url} returned HTTP {sec_txt.status_code}.",
                remediation="Publish a RFC 9116 security.txt file with vulnerability disclosure contact details.",
                manual_verification_required=False,
                manual_verification_note="",
            )
        )

    return findings
