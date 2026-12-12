"""TLS protocol, cipher suite, HTTPS redirect, and X.509 certificate analyzer."""

from __future__ import annotations

from web_sec_checker.models import CollectedTargetData, Finding

LEGACY_TLS_PROTOCOLS = frozenset({"SSLv2", "SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1"})
WEAK_CIPHER_TOKENS = ("NULL", "EXPORT", "EXP", "RC4", "DES", "3DES", "MD5", "ANON")


def analyze_tls(data: CollectedTargetData) -> list[Finding]:
    """Evaluate TLS handshake, certificate validity, and HTTP-to-HTTPS redirection."""
    findings: list[Finding] = []
    target = data.primary_response.final_url if data.primary_response else data.target_url

    if data.http_redirects_to_https is False:
        findings.append(
            Finding(
                target_url=data.target_url,
                check_id="TLS-HTTPS-REDIRECT",
                category="tls",
                title="HTTP Endpoint Does Not Redirect to HTTPS",
                finding_type="transport_risk",
                severity="Medium",
                confidence="Confirmed",
                evidence=f"HTTP request to {data.target_url} remained on cleartext HTTP (final URL: {target}).",
                remediation="Configure a permanent 301/308 redirect from HTTP to HTTPS and enable HSTS.",
                manual_verification_required=True,
                manual_verification_note="Confirm whether an HTTPS listener exists for this service in the deployment environment.",
            )
        )

    tls = data.tls
    if tls is None or tls.handshake_error:
        return findings

    # 1. Legacy TLS versions
    legacy_found = sorted(
        set(tls.supported_legacy_protocols)
        | ({tls.negotiated_protocol} if tls.negotiated_protocol in LEGACY_TLS_PROTOCOLS else set())
    )
    if legacy_found:
        sev = "High" if any(p in ("SSLv2", "SSLv3", "TLSv1", "TLSv1.0") for p in legacy_found) else "Medium"
        findings.append(
            Finding(
                target_url=target,
                check_id="TLS-PROTO",
                category="tls",
                title="Deprecated TLS Protocol Version Supported",
                finding_type="weak_configuration",
                severity=sev,
                confidence="Confirmed",
                evidence=f"Legacy protocol(s) accepted: {', '.join(legacy_found)} (default negotiated: {tls.negotiated_protocol}).",
                remediation="Disable TLS 1.0 and TLS 1.1; configure the server to accept only TLS 1.2 and TLS 1.3.",
                manual_verification_required=False,
                manual_verification_note="",
            )
        )

    # 2. Cipher strength
    if tls.cipher_name:
        upper_cipher = tls.cipher_name.upper()
        weak_tokens = [tok for tok in WEAK_CIPHER_TOKENS if tok in upper_cipher]
        low_bits = tls.cipher_bits is not None and tls.cipher_bits < 128
        if weak_tokens or low_bits:
            sev = "High" if ("NULL" in weak_tokens or "EXPORT" in weak_tokens) else "Medium"
            findings.append(
                Finding(
                    target_url=target,
                    check_id="TLS-CIPHER",
                    category="tls",
                    title="Weak TLS Cipher Suite Negotiated",
                    finding_type="weak_configuration",
                    severity=sev,
                    confidence="Confirmed",
                    evidence=f"Negotiated cipher: {tls.cipher_name} ({tls.cipher_bits} bits) on {tls.negotiated_protocol}.",
                    remediation="Restrict server cipher suites to modern AEAD suites (AES-GCM, ChaCha20-Poly1305) with ECDHE forward secrecy.",
                    manual_verification_required=False,
                    manual_verification_note="",
                )
            )

    # 3. Certificate checks
    if tls.cert_is_expired:
        findings.append(
            Finding(
                target_url=target,
                check_id="TLS-CERT-EXPIRED",
                category="tls",
                title="TLS Certificate Is Expired",
                finding_type="transport_risk",
                severity="High",
                confidence="Confirmed",
                evidence=f"Subject={tls.cert_subject}; NotAfter={tls.cert_not_after}",
                remediation="Renew and deploy a valid TLS certificate immediately.",
                manual_verification_required=False,
                manual_verification_note="",
            )
        )
    elif tls.cert_is_not_yet_valid:
        findings.append(
            Finding(
                target_url=target,
                check_id="TLS-CERT-NOT-YET-VALID",
                category="tls",
                title="TLS Certificate Is Not Yet Valid",
                finding_type="transport_risk",
                severity="Medium",
                confidence="Confirmed",
                evidence=f"Subject={tls.cert_subject}; NotBefore={tls.cert_not_before}",
                remediation="Verify system clock synchronization and deploy a certificate valid for the current date.",
                manual_verification_required=False,
                manual_verification_note="",
            )
        )
    elif tls.cert_days_remaining is not None and tls.cert_days_remaining <= 30:
        findings.append(
            Finding(
                target_url=target,
                check_id="TLS-CERT-EXPIRING",
                category="tls",
                title="TLS Certificate Expiring Within 30 Days",
                finding_type="weak_configuration",
                severity="Low",
                confidence="Confirmed",
                evidence=f"Subject={tls.cert_subject}; NotAfter={tls.cert_not_after} ({tls.cert_days_remaining} days remaining)",
                remediation="Renew the TLS certificate before expiration and automate renewal.",
                manual_verification_required=False,
                manual_verification_note="",
            )
        )

    if not tls.cert_hostname_matches:
        findings.append(
            Finding(
                target_url=target,
                check_id="TLS-CERT-HOSTNAME",
                category="tls",
                title="TLS Certificate Hostname Mismatch",
                finding_type="transport_risk",
                severity="High",
                confidence="Confirmed",
                evidence=f"Target host '{tls.host}' did not match certificate SANs ({', '.join(tls.cert_sans) or 'none'}) or subject ({tls.cert_subject}).",
                remediation="Issue a certificate whose Subject Alternative Name (SAN) covers the target hostname or IP.",
                manual_verification_required=False,
                manual_verification_note="",
            )
        )

    if tls.cert_is_self_signed:
        findings.append(
            Finding(
                target_url=target,
                check_id="TLS-CERT-UNTRUSTED",
                category="tls",
                title="Self-Signed or Untrusted TLS Certificate",
                finding_type="transport_risk",
                severity="Medium",
                confidence="Confirmed",
                evidence=f"Subject={tls.cert_subject}; Issuer={tls.cert_issuer} (failed system CA chain verification).",
                remediation="Use a certificate signed by a trusted Certificate Authority (or internal enterprise PKI) in production.",
                manual_verification_required=True,
                manual_verification_note="In isolated local test labs, self-signed certificates may be expected if intentionally used for testing.",
            )
        )

    return findings
