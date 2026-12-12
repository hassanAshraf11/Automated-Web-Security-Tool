"""HTTP security header and banner disclosure analyzer."""

from __future__ import annotations

import re
from urllib.parse import urlsplit

from web_sec_checker.models import CollectedTargetData, Finding

MIN_HSTS_MAX_AGE = 15_552_000  # 180 days
SAFE_REFERRER_POLICIES = frozenset(
    {
        "no-referrer",
        "same-origin",
        "strict-origin",
        "strict-origin-when-cross-origin",
    }
)
VERSIONED_BANNER_RE = re.compile(r"/\d+(?:\.\d+)+")


def _extract_csp_directives(csp_value: str) -> dict[str, list[str]]:
    directives: dict[str, list[str]] = {}
    for raw_part in csp_value.split(";"):
        tokens = raw_part.strip().split()
        if not tokens:
            continue
        directives[tokens[0].lower()] = [tok.lower() for tok in tokens[1:]]
    return directives


def _has_effective_frame_ancestors(csp_value: str | None) -> bool:
    if not csp_value:
        return False
    directives = _extract_csp_directives(csp_value)
    values = directives.get("frame-ancestors")
    if not values:
        return False
    return "*" not in values


def analyze_headers(data: CollectedTargetData) -> list[Finding]:
    """Analyze HTTP response headers for security controls and version leaks."""
    resp = data.primary_response
    if resp is None:
        return []

    findings: list[Finding] = []
    target = resp.final_url
    scheme = urlsplit(target).scheme.lower()

    # 1. HSTS (only valid over HTTPS per RFC 6797)
    if scheme == "https":
        hsts = resp.get_first_header("Strict-Transport-Security")
        if not hsts:
            findings.append(
                Finding(
                    target_url=target,
                    check_id="HDR-HSTS",
                    category="headers",
                    title="Missing Strict-Transport-Security (HSTS) Header",
                    finding_type="missing_control",
                    severity="Low",
                    confidence="Confirmed",
                    evidence=f"HTTPS response from {target} (HTTP {resp.status_code}) did not include Strict-Transport-Security.",
                    remediation="Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains' to HTTPS responses.",
                    manual_verification_required=True,
                    manual_verification_note="Verify whether HSTS is enforced at a reverse proxy/load balancer in production.",
                )
            )
        else:
            max_age_match = re.search(r"max-age\s*=\s*(\d+)", hsts, re.IGNORECASE)
            max_age = int(max_age_match.group(1)) if max_age_match else 0
            if max_age < MIN_HSTS_MAX_AGE:
                findings.append(
                    Finding(
                        target_url=target,
                        check_id="HDR-HSTS",
                        category="headers",
                        title="Weak Strict-Transport-Security max-age Value",
                        finding_type="weak_configuration",
                        severity="Low",
                        confidence="Confirmed",
                        evidence=f"Strict-Transport-Security: {hsts}",
                        remediation="Increase HSTS max-age to at least 15552000 seconds (180 days), ideally 31536000 (1 year).",
                        manual_verification_required=False,
                        manual_verification_note="",
                    )
                )

    # 2. Content-Security-Policy
    csp = resp.get_first_header("Content-Security-Policy")
    if not csp:
        findings.append(
            Finding(
                target_url=target,
                check_id="HDR-CSP",
                category="headers",
                title="Missing Content-Security-Policy (CSP) Header",
                finding_type="missing_control",
                severity="Low",
                confidence="Confirmed",
                evidence=f"Response from {target} did not include a Content-Security-Policy header.",
                remediation="Define a restrictive Content-Security-Policy (e.g., default-src 'self'; object-src 'none'; base-uri 'self').",
                manual_verification_required=True,
                manual_verification_note="Missing CSP is a defense-in-depth gap; verify separately whether any XSS injection vector exists.",
            )
        )
    else:
        directives = _extract_csp_directives(csp)
        risky_tokens = {"'unsafe-inline'", "'unsafe-eval'", "*"}
        weak_notes: list[str] = []
        for dir_name in ("default-src", "script-src"):
            tokens = set(directives.get(dir_name, []))
            found = sorted(tokens & risky_tokens)
            if found:
                weak_notes.append(f"{dir_name} allows {', '.join(found)}")
        if weak_notes:
            findings.append(
                Finding(
                    target_url=target,
                    check_id="HDR-CSP",
                    category="headers",
                    title="Permissive Content-Security-Policy Directives",
                    finding_type="weak_configuration",
                    severity="Medium",
                    confidence="Confirmed",
                    evidence=f"Content-Security-Policy: {csp} ({'; '.join(weak_notes)})",
                    remediation="Remove 'unsafe-inline', 'unsafe-eval', and wildcard '*' from script-src/default-src; use nonces or hashes.",
                    manual_verification_required=True,
                    manual_verification_note="Review whether inline scripts can be migrated to nonce-based CSP and test for XSS separately.",
                )
            )

    # 3. Clickjacking protection (X-Frame-Options or CSP frame-ancestors)
    xfo = resp.get_first_header("X-Frame-Options")
    has_csp_framing = _has_effective_frame_ancestors(csp)
    if not has_csp_framing:
        if not xfo:
            findings.append(
                Finding(
                    target_url=target,
                    check_id="HDR-CLICKJACK",
                    category="headers",
                    title="Missing Anti-Framing Protection (X-Frame-Options / CSP frame-ancestors)",
                    finding_type="missing_control",
                    severity="Low",
                    confidence="Confirmed",
                    evidence=f"Response from {target} lacked both X-Frame-Options and CSP frame-ancestors.",
                    remediation="Set 'Content-Security-Policy: frame-ancestors 'self'' (or 'none') and 'X-Frame-Options: DENY' or 'SAMEORIGIN'.",
                    manual_verification_required=True,
                    manual_verification_note="Verify in a browser whether sensitive state-changing actions exist and actually render inside an iframe.",
                )
            )
        elif xfo.strip().upper() not in ("DENY", "SAMEORIGIN"):
            findings.append(
                Finding(
                    target_url=target,
                    check_id="HDR-CLICKJACK",
                    category="headers",
                    title="Invalid or Weak X-Frame-Options Directive",
                    finding_type="weak_configuration",
                    severity="Low",
                    confidence="Confirmed",
                    evidence=f"X-Frame-Options: {xfo}",
                    remediation="Use 'X-Frame-Options: DENY' or 'SAMEORIGIN' alongside CSP frame-ancestors.",
                    manual_verification_required=True,
                    manual_verification_note="Confirm browser framing behavior on sensitive UI endpoints.",
                )
            )

    # 4. X-Content-Type-Options
    xcto = resp.get_first_header("X-Content-Type-Options")
    if not xcto:
        findings.append(
            Finding(
                target_url=target,
                check_id="HDR-NOSNIFF",
                category="headers",
                title="Missing X-Content-Type-Options Header",
                finding_type="missing_control",
                severity="Low",
                confidence="Confirmed",
                evidence=f"Response from {target} did not include X-Content-Type-Options.",
                remediation="Set 'X-Content-Type-Options: nosniff' on all responses.",
                manual_verification_required=False,
                manual_verification_note="",
            )
        )
    elif xcto.strip().lower() != "nosniff":
        findings.append(
            Finding(
                target_url=target,
                check_id="HDR-NOSNIFF",
                category="headers",
                title="Unexpected X-Content-Type-Options Value",
                finding_type="weak_configuration",
                severity="Low",
                confidence="Confirmed",
                evidence=f"X-Content-Type-Options: {xcto}",
                remediation="Set 'X-Content-Type-Options: nosniff'.",
                manual_verification_required=False,
                manual_verification_note="",
            )
        )

    # 5. Referrer-Policy
    referrer = resp.get_first_header("Referrer-Policy")
    if not referrer:
        findings.append(
            Finding(
                target_url=target,
                check_id="HDR-REFERRER",
                category="headers",
                title="Missing Referrer-Policy Header",
                finding_type="missing_control",
                severity="Info",
                confidence="Confirmed",
                evidence=f"Response from {target} did not include a Referrer-Policy header.",
                remediation="Add 'Referrer-Policy: strict-origin-when-cross-origin' or 'no-referrer'.",
                manual_verification_required=False,
                manual_verification_note="",
            )
        )
    elif referrer.strip().lower() not in SAFE_REFERRER_POLICIES:
        if referrer.strip().lower() in ("unsafe-url", "no-referrer-when-downgrade"):
            findings.append(
                Finding(
                    target_url=target,
                    check_id="HDR-REFERRER",
                    category="headers",
                    title="Permissive Referrer-Policy Configuration",
                    finding_type="weak_configuration",
                    severity="Low",
                    confidence="Confirmed",
                    evidence=f"Referrer-Policy: {referrer}",
                    remediation="Change Referrer-Policy to 'strict-origin-when-cross-origin' or 'no-referrer'.",
                    manual_verification_required=True,
                    manual_verification_note="Check whether sensitive tokens or PII appear in URL query strings.",
                )
            )

    # 6. Permissions-Policy (and deprecated Feature-Policy note)
    if not resp.get_first_header("Permissions-Policy"):
        feature_policy = resp.get_first_header("Feature-Policy")
        evidence = (
            f"Response from {target} used deprecated Feature-Policy ({feature_policy}) without Permissions-Policy."
            if feature_policy
            else f"Response from {target} did not include a Permissions-Policy header."
        )
        findings.append(
            Finding(
                target_url=target,
                check_id="HDR-PERMS",
                category="headers",
                title="Missing Permissions-Policy Header",
                finding_type="missing_control",
                severity="Info",
                confidence="Confirmed",
                evidence=evidence,
                remediation="Define a minimal Permissions-Policy disabling unused browser APIs (e.g., geolocation=(), camera=(), microphone=()).",
                manual_verification_required=False,
                manual_verification_note="",
            )
        )

    # 7. Wildcard CORS policy
    acao = resp.get_first_header("Access-Control-Allow-Origin")
    if acao and acao.strip() == "*":
        acac = resp.get_first_header("Access-Control-Allow-Credentials")
        cred_note = f"; Access-Control-Allow-Credentials: {acac}" if acac else ""
        findings.append(
            Finding(
                target_url=target,
                check_id="HDR-CORS-WILDCARD",
                category="headers",
                title="Permissive Wildcard CORS Header (Access-Control-Allow-Origin: *)",
                finding_type="weak_configuration",
                severity="Low",
                confidence="Confirmed",
                evidence=f"Access-Control-Allow-Origin: *{cred_note}",
                remediation="Restrict Access-Control-Allow-Origin to explicit trusted origins if the endpoint serves non-public or sensitive data.",
                manual_verification_required=True,
                manual_verification_note="Public static assets may intentionally allow '*'; confirm whether sensitive or authenticated endpoints expose wildcard/reflected CORS.",
            )
        )

    # 8. Server / Technology banner information disclosure
    leaked_banners: list[str] = []
    server_hdr = resp.get_first_header("Server")
    if server_hdr and VERSIONED_BANNER_RE.search(server_hdr):
        leaked_banners.append(f"Server: {server_hdr}")

    for hdr_name in ("X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version"):
        val = resp.get_first_header(hdr_name)
        if val:
            leaked_banners.append(f"{hdr_name}: {val}")

    if leaked_banners:
        findings.append(
            Finding(
                target_url=target,
                check_id="HDR-INFO-LEAK",
                category="headers",
                title="Server or Framework Version Disclosed in HTTP Headers",
                finding_type="information_disclosure",
                severity="Info",
                confidence="Confirmed",
                evidence="; ".join(leaked_banners),
                remediation="Suppress or generalize Server, X-Powered-By, and framework version headers at the web server or reverse proxy.",
                manual_verification_required=False,
                manual_verification_note="",
            )
        )

    return findings
