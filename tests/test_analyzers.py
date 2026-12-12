"""Unit tests for header, cookie, TLS, and endpoint analyzers."""

from __future__ import annotations

from web_sec_checker.analyzers import (
    analyze_cookies,
    analyze_endpoints,
    analyze_headers,
    analyze_tls,
)
from web_sec_checker.models import (
    CollectedTargetData,
    HttpResponseObservation,
    TlsObservation,
)


def test_headers_hsts_not_flagged_on_http_and_frame_ancestors_suppresses_xfo() -> None:
    obs = HttpResponseObservation(
        requested_url="http://127.0.0.1:8080/",
        final_url="http://127.0.0.1:8080/",
        status_code=200,
        headers=[
            ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
            ("X-Content-Type-Options", "nosniff"),
            ("Referrer-Policy", "no-referrer"),
            ("Permissions-Policy", "camera=()"),
            ("Server", "custom-proxy"),
        ],
    )
    findings = analyze_headers(CollectedTargetData(target_url=obs.final_url, primary_response=obs))
    assert findings == []


def test_headers_detect_weak_csp_and_version_disclosure() -> None:
    obs = HttpResponseObservation(
        requested_url="https://127.0.0.1:8443/",
        final_url="https://127.0.0.1:8443/",
        status_code=200,
        headers=[
            ("Strict-Transport-Security", "max-age=300"),
            ("Content-Security-Policy", "script-src 'self' 'unsafe-inline'"),
            ("X-Content-Type-Options", "nosniff"),
            ("Referrer-Policy", "unsafe-url"),
            ("Permissions-Policy", "geolocation=()"),
            ("X-Frame-Options", "SAMEORIGIN"),
            ("Access-Control-Allow-Origin", "*"),
            ("Server", "nginx/1.24.0"),
            ("X-Powered-By", "Express"),
        ],
    )
    findings = analyze_headers(CollectedTargetData(target_url=obs.final_url, primary_response=obs))
    ids = {f.check_id for f in findings}
    assert ids == {"HDR-HSTS", "HDR-CSP", "HDR-REFERRER", "HDR-CORS-WILDCARD", "HDR-INFO-LEAK"}


def test_cookie_values_are_redacted_and_samesite_none_without_secure_flagged() -> None:
    obs = HttpResponseObservation(
        requested_url="https://127.0.0.1:8443/",
        final_url="https://127.0.0.1:8443/",
        status_code=200,
        headers=[
            ("Set-Cookie", "session_id=SUPER_SECRET_VALUE; Path=/; SameSite=None"),
        ],
    )
    findings = analyze_cookies(CollectedTargetData(target_url=obs.final_url, primary_response=obs))
    assert {f.check_id for f in findings} == {"CK-SECURE", "CK-HTTPONLY", "CK-SAMESITE"}
    for finding in findings:
        assert "SUPER_SECRET_VALUE" not in finding.evidence
        assert "[REDACTED]" in finding.evidence


def test_tls_analyzer_flags_legacy_weak_cipher_expired_and_mismatch() -> None:
    tls = TlsObservation(
        host="127.0.0.1",
        port=8443,
        negotiated_protocol="TLSv1.2",
        supported_legacy_protocols=["TLSv1", "TLSv1.1"],
        cipher_name="TLS_RSA_WITH_RC4_128_SHA",
        cipher_bits=128,
        cert_subject="CN=wrong.local",
        cert_issuer="CN=wrong.local",
        cert_sans=["DNS:wrong.local"],
        cert_not_before="2020-01-01T00:00:00+00:00",
        cert_not_after="2021-01-01T00:00:00+00:00",
        cert_is_expired=True,
        cert_is_self_signed=True,
        cert_hostname_matches=False,
    )
    data = CollectedTargetData(
        target_url="https://127.0.0.1:8443/",
        tls=tls,
        http_redirects_to_https=False,
    )
    findings = analyze_tls(data)
    ids = {f.check_id for f in findings}
    assert ids == {
        "TLS-HTTPS-REDIRECT",
        "TLS-PROTO",
        "TLS-CIPHER",
        "TLS-CERT-EXPIRED",
        "TLS-CERT-HOSTNAME",
        "TLS-CERT-UNTRUSTED",
    }


def test_endpoint_analyzer_detects_trace_and_stack_trace() -> None:
    data = CollectedTargetData(
        target_url="http://127.0.0.1:8080/",
        primary_response=HttpResponseObservation(
            requested_url="http://127.0.0.1:8080/",
            final_url="http://127.0.0.1:8080/",
            status_code=200,
            headers=[],
        ),
        trace_response=HttpResponseObservation(
            requested_url="http://127.0.0.1:8080/",
            final_url="http://127.0.0.1:8080/",
            status_code=200,
            headers=[("Content-Type", "message/http")],
            body_snippet="TRACE / HTTP/1.1",
        ),
        not_found_response=HttpResponseObservation(
            requested_url="http://127.0.0.1:8080/__web_sec_checker_nonexistent_404__",
            final_url="http://127.0.0.1:8080/__web_sec_checker_nonexistent_404__",
            status_code=404,
            headers=[],
            body_snippet="Traceback (most recent call last):\n  File 'app.py'",
        ),
    )
    findings = analyze_endpoints(data)
    assert {f.check_id for f in findings} == {"EP-TRACE", "EP-ERROR-LEAK"}
