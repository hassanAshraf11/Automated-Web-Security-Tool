"""Non-destructive HTTP and TLS collector with per-hop scope enforcement."""

from __future__ import annotations

import datetime as dt
import fnmatch
import ipaddress
import socket
import ssl
import warnings
from urllib.parse import urljoin, urlsplit

import httpx
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from web_sec_checker.models import (
    CollectedTargetData,
    HttpResponseObservation,
    ScanError,
    TlsObservation,
)
from web_sec_checker.scope import ScopeError, ScopePolicy, validate_target_url

MAX_REDIRECTS = 5
MAX_BODY_SNIPPET_BYTES = 16384
USER_AGENT = "web-sec-checker/0.1.0 (authorized-lab-hygiene)"


def _build_origin(url: str) -> str:
    parsed = urlsplit(url)
    return f"{parsed.scheme.lower()}://{parsed.netloc}"


def _extract_headers(response: httpx.Response) -> list[tuple[str, str]]:
    return [
        (k.decode("latin-1"), v.decode("latin-1"))
        for k, v in response.headers.raw
    ]


def _to_http_observation(
    requested_url: str,
    response: httpx.Response,
    redirect_chain: list[str],
) -> HttpResponseObservation:
    snippet = response.text[:MAX_BODY_SNIPPET_BYTES] if response.content else ""
    return HttpResponseObservation(
        requested_url=requested_url,
        final_url=str(response.url),
        status_code=response.status_code,
        headers=_extract_headers(response),
        body_snippet=snippet,
        redirect_chain=redirect_chain,
    )


def _request_with_scope(
    client: httpx.Client,
    method: str,
    url: str,
    policy: ScopePolicy,
    follow_redirects: bool = True,
) -> HttpResponseObservation:
    """Issue a single HTTP request, validating every redirect hop against lab scope."""
    current_url = validate_target_url(url, policy)
    chain: list[str] = [current_url]

    for _ in range(MAX_REDIRECTS + 1):
        resp = client.request(method, current_url, follow_redirects=False)
        if follow_redirects and resp.is_redirect and "location" in resp.headers:
            next_url = urljoin(current_url, resp.headers["location"])
            current_url = validate_target_url(next_url, policy)
            chain.append(current_url)
            continue
        return _to_http_observation(url, resp, chain)

    raise httpx.TooManyRedirects(f"Exceeded {MAX_REDIRECTS} redirects for {url}")


def _match_hostname(host: str, cert: x509.Certificate) -> bool:
    """Verify whether `host` matches a certificate SAN or fallback Common Name."""
    host_norm = host.lower().rstrip(".")
    try:
        host_ip = ipaddress.ip_address(host_norm)
    except ValueError:
        host_ip = None

    try:
        san_ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        sans = san_ext.value
        if host_ip is not None:
            return host_ip in sans.get_values_for_type(x509.IPAddress)
        dns_names = [name.lower() for name in sans.get_values_for_type(x509.DNSName)]
        for pattern in dns_names:
            if pattern.startswith("*."):
                # Single-label wildcard match per RFC 6125
                suffix = pattern[1:]
                if host_norm.endswith(suffix) and "." not in host_norm[: -len(suffix)]:
                    return True
            elif fnmatch.fnmatchcase(host_norm, pattern):
                return True
        return False
    except x509.ExtensionNotFound:
        cn_attrs = cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
        return any(str(attr.value).lower() == host_norm for attr in cn_attrs)


def _extract_sans(cert: x509.Certificate) -> list[str]:
    try:
        san_ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        dns = [f"DNS:{name}" for name in san_ext.value.get_values_for_type(x509.DNSName)]
        ips = [f"IP:{ip}" for ip in san_ext.value.get_values_for_type(x509.IPAddress)]
        return dns + ips
    except x509.ExtensionNotFound:
        return []


def _probe_legacy_tls(host: str, port: int, timeout: float) -> list[str]:
    """Attempt cautious handshakes for deprecated TLS 1.0 and TLS 1.1 protocols."""
    supported: list[str] = []
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        legacy_versions = []
        if hasattr(ssl.TLSVersion, "TLSv1"):
            legacy_versions.append(("TLSv1", ssl.TLSVersion.TLSv1))
        if hasattr(ssl.TLSVersion, "TLSv1_1"):
            legacy_versions.append(("TLSv1.1", ssl.TLSVersion.TLSv1_1))

        for label, version in legacy_versions:
            try:
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                ctx.minimum_version = version
                ctx.maximum_version = version
                with socket.create_connection((host, port), timeout=timeout) as raw_sock:
                    with ctx.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
                        if tls_sock.version():
                            supported.append(label)
            except (ssl.SSLError, ValueError, OSError):
                continue
    return supported


def _check_trusted_chain(host: str, port: int, timeout: float) -> bool:
    """Return True if the system trust store validates the peer certificate."""
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=timeout) as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname=host):
                return True
    except (ssl.SSLError, OSError):
        return False


def collect_tls_observation(host: str, port: int, timeout: float) -> TlsObservation:
    """Collect TLS protocol, cipher, and X.509 certificate metadata."""
    obs = TlsObservation(host=host, port=port)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    try:
        with socket.create_connection((host, port), timeout=timeout) as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
                obs.negotiated_protocol = tls_sock.version()
                cipher = tls_sock.cipher()
                if cipher:
                    obs.cipher_name = cipher[0]
                    obs.cipher_bits = cipher[2]
                der_cert = tls_sock.getpeercert(binary_form=True)
    except (ssl.SSLError, OSError) as exc:
        obs.handshake_error = str(exc)
        return obs

    if der_cert:
        cert = x509.load_der_x509_certificate(der_cert)
        now = dt.datetime.now(dt.timezone.utc)
        not_before = cert.not_valid_before_utc
        not_after = cert.not_valid_after_utc

        obs.cert_subject = cert.subject.rfc4514_string()
        obs.cert_issuer = cert.issuer.rfc4514_string()
        obs.cert_sans = _extract_sans(cert)
        obs.cert_not_before = not_before.isoformat()
        obs.cert_not_after = not_after.isoformat()
        obs.cert_is_not_yet_valid = now < not_before
        obs.cert_is_expired = now > not_after
        obs.cert_days_remaining = int((not_after - now).total_seconds() // 86400)
        obs.cert_hostname_matches = _match_hostname(host, cert)
        obs.cert_is_self_signed = (cert.subject == cert.issuer) or (
            not _check_trusted_chain(host, port, timeout)
        )

        # Note small RSA/EC key sizes via cipher/cert metadata if needed later
        _ = (rsa.RSAPublicKey, ec.EllipticCurvePublicKey)

    obs.supported_legacy_protocols = _probe_legacy_tls(host, port, timeout)
    return obs


def collect_target(
    raw_url: str,
    policy: ScopePolicy,
    timeout: float = 5.0,
) -> CollectedTargetData:
    """Collect non-destructive HTTP and TLS observations for a single target URL."""
    data = CollectedTargetData(target_url=raw_url)
    try:
        normalized_url = validate_target_url(raw_url, policy)
        data.target_url = normalized_url
    except ScopeError as exc:
        data.errors.append(
            ScanError(
                target_url=raw_url,
                stage="scope",
                error_type="ScopeError",
                message=str(exc),
            )
        )
        return data

    # verify=False allows inspecting HTTP headers/cookies even on self-signed/expired lab certs;
    # certificate validity is independently audited by collect_tls_observation.
    with httpx.Client(
        timeout=timeout,
        verify=False,
        headers={"User-Agent": USER_AGENT},
    ) as client:
        try:
            primary = _request_with_scope(client, "GET", normalized_url, policy, follow_redirects=True)
            data.primary_response = primary
        except (httpx.HTTPError, ScopeError) as exc:
            data.errors.append(
                ScanError(
                    target_url=normalized_url,
                    stage="http",
                    error_type=type(exc).__name__,
                    message=str(exc),
                )
            )
            return data

        parsed_initial = urlsplit(normalized_url)
        parsed_final = urlsplit(primary.final_url)

        if parsed_initial.scheme == "http":
            data.http_redirects_to_https = parsed_final.scheme == "https"
        elif parsed_initial.scheme == "https" and (parsed_initial.port in (None, 443)):
            http_counterpart = f"http://{parsed_initial.hostname}{parsed_initial.path or '/'}"
            try:
                http_probe = _request_with_scope(
                    client, "GET", http_counterpart, policy, follow_redirects=True
                )
                data.http_redirects_to_https = urlsplit(http_probe.final_url).scheme == "https"
            except (httpx.HTTPError, ScopeError):
                # No HTTP listener on port 80 is valid and safer than failing
                data.http_redirects_to_https = None

        origin = _build_origin(primary.final_url)

        for attr, method, target in (
            ("options_response", "OPTIONS", primary.final_url),
            ("trace_response", "TRACE", primary.final_url),
            ("not_found_response", "GET", f"{origin}/__web_sec_checker_nonexistent_404__"),
            ("robots_response", "GET", f"{origin}/robots.txt"),
            ("security_txt_response", "GET", f"{origin}/.well-known/security.txt"),
        ):
            try:
                obs = _request_with_scope(
                    client,
                    method,
                    target,
                    policy,
                    follow_redirects=(method == "GET" and "404" not in target),
                )
                setattr(data, attr, obs)
            except (httpx.HTTPError, ScopeError) as exc:
                data.errors.append(
                    ScanError(
                        target_url=target,
                        stage="http_probe",
                        error_type=type(exc).__name__,
                        message=str(exc),
                    )
                )

    if parsed_final.scheme == "https" and parsed_final.hostname:
        tls_port = parsed_final.port or 443
        data.tls = collect_tls_observation(parsed_final.hostname, tls_port, timeout)
        if data.tls.handshake_error:
            data.errors.append(
                ScanError(
                    target_url=primary.final_url,
                    stage="tls",
                    error_type="TLSHandshakeError",
                    message=data.tls.handshake_error,
                )
            )

    return data
