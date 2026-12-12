"""Cookie security attribute analyzer."""

from __future__ import annotations

from urllib.parse import urlsplit

from web_sec_checker.models import CollectedTargetData, Finding

SESSION_COOKIE_HINTS = ("sess", "sid", "auth", "token", "jwt", "login", "csrf")


def _parse_set_cookie(raw_header: str) -> tuple[str, dict[str, str | bool], str]:
    """Parse a raw Set-Cookie header into (cookie_name, attrs, redacted_header)."""
    parts = [part.strip() for part in raw_header.split(";") if part.strip()]
    if not parts:
        return ("", {}, "")

    name_val = parts[0]
    if "=" in name_val:
        name, _ = name_val.split("=", 1)
        cookie_name = name.strip()
        redacted_first = f"{cookie_name}=[REDACTED]"
    else:
        cookie_name = name_val.strip()
        redacted_first = "[REDACTED]"

    attrs: dict[str, str | bool] = {}
    for attr in parts[1:]:
        if "=" in attr:
            k, v = attr.split("=", 1)
            attrs[k.strip().lower()] = v.strip()
        else:
            attrs[attr.lower()] = True

    redacted_header = "; ".join([redacted_first, *parts[1:]])
    return cookie_name, attrs, redacted_header


def _looks_like_sensitive_cookie(cookie_name: str) -> bool:
    lowered = cookie_name.lower()
    return any(hint in lowered for hint in SESSION_COOKIE_HINTS)


def analyze_cookies(data: CollectedTargetData) -> list[Finding]:
    """Inspect Set-Cookie headers for missing Secure, HttpOnly, and SameSite attributes."""
    resp = data.primary_response
    if resp is None:
        return []

    raw_cookies = resp.get_header_values("Set-Cookie")
    if not raw_cookies:
        return []

    findings: list[Finding] = []
    target = resp.final_url
    scheme = urlsplit(target).scheme.lower()

    for raw_cookie in raw_cookies:
        name, attrs, redacted = _parse_set_cookie(raw_cookie)
        if not name:
            continue

        is_sensitive = _looks_like_sensitive_cookie(name)
        has_secure = bool(attrs.get("secure"))
        has_httponly = bool(attrs.get("httponly"))
        samesite_raw = attrs.get("samesite")
        samesite = str(samesite_raw).lower() if isinstance(samesite_raw, str) else ""

        if not has_secure:
            sev = "Medium" if (scheme == "https" or is_sensitive) else "Low"
            findings.append(
                Finding(
                    target_url=target,
                    check_id="CK-SECURE",
                    category="cookies",
                    title=f"Cookie '{name}' Missing Secure Attribute",
                    finding_type="weak_configuration",
                    severity=sev,
                    confidence="Confirmed",
                    evidence=f"Set-Cookie: {redacted} (observed on {scheme.upper()} response)",
                    remediation="Add the 'Secure' attribute so browsers transmit the cookie exclusively over HTTPS.",
                    manual_verification_required=True,
                    manual_verification_note="Confirm whether this cookie carries session/auth state and ensure HTTPS is enforced.",
                )
            )

        if not has_httponly:
            sev = "Medium" if is_sensitive else "Low"
            findings.append(
                Finding(
                    target_url=target,
                    check_id="CK-HTTPONLY",
                    category="cookies",
                    title=f"Cookie '{name}' Missing HttpOnly Attribute",
                    finding_type="weak_configuration",
                    severity=sev,
                    confidence="Confirmed",
                    evidence=f"Set-Cookie: {redacted}",
                    remediation="Add the 'HttpOnly' attribute unless client-side JavaScript legitimately requires reading this cookie.",
                    manual_verification_required=True,
                    manual_verification_note="Verify whether the cookie holds sensitive/session data and check separately for XSS.",
                )
            )

        if not samesite:
            findings.append(
                Finding(
                    target_url=target,
                    check_id="CK-SAMESITE",
                    category="cookies",
                    title=f"Cookie '{name}' Missing SameSite Attribute",
                    finding_type="weak_configuration",
                    severity="Low",
                    confidence="Confirmed",
                    evidence=f"Set-Cookie: {redacted}",
                    remediation="Explicitly set 'SameSite=Lax' or 'SameSite=Strict' (or 'SameSite=None; Secure' for legitimate cross-site flows).",
                    manual_verification_required=True,
                    manual_verification_note="Verify whether state-changing endpoints rely on this cookie without CSRF tokens.",
                )
            )
        elif samesite == "none" and not has_secure:
            findings.append(
                Finding(
                    target_url=target,
                    check_id="CK-SAMESITE",
                    category="cookies",
                    title=f"Cookie '{name}' Sets SameSite=None Without Secure",
                    finding_type="weak_configuration",
                    severity="Medium",
                    confidence="Confirmed",
                    evidence=f"Set-Cookie: {redacted}",
                    remediation="Add the 'Secure' attribute whenever 'SameSite=None' is used, or switch to 'SameSite=Lax'.",
                    manual_verification_required=False,
                    manual_verification_note="",
                )
            )

    return findings
