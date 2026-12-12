# Defined Security Checks & Finding Classification Rules

## 1. Finding Taxonomy
To avoid treating missing defensive headers as proven exploits, every finding carries three orthogonal attributes:

- **`finding_type`**:
  - `missing_control`: A defense-in-depth header or policy file is absent (e.g., `HDR-CSP`, `HDR-PERMS`, `EP-SECURITY-TXT`). Presence of a gap does **not** prove an exploitable vulnerability.
  - `weak_configuration`: A security control is present but configured weakly (e.g., `Strict-Transport-Security: max-age=60`, `CSP` with `'unsafe-inline'`, cookies missing `HttpOnly`/`Secure`/`SameSite`, `TRACE` enabled, legacy TLS).
  - `information_disclosure`: Server/framework versions or debug stack traces observed directly in HTTP responses (`HDR-INFO-LEAK`, `EP-ERROR-LEAK`).
  - `transport_risk`: Cleartext HTTP without HTTPS redirect, expired/mismatched/untrusted TLS certificate (`TLS-HTTPS-REDIRECT`, `TLS-CERT-*`).
- **`severity`**: `Info`, `Low`, `Medium`, `High`
- **`confidence`**: `Confirmed` (observed directly in response/handshake), `Firm`, `Tentative`

## 2. False-Positive Reduction Rules
1. **HSTS only on HTTPS (`HDR-HSTS`)**: Browsers ignore `Strict-Transport-Security` over plain HTTP (RFC 6797), so `HDR-HSTS` is never flagged on an `http://` response; instead `TLS-HTTPS-REDIRECT` captures missing HTTPS enforcement.
2. **CSP `frame-ancestors` vs `X-Frame-Options` (`HDR-CLICKJACK`)**: If a valid `Content-Security-Policy` `frame-ancestors` directive (without `*`) is present, missing `X-Frame-Options` is suppressed.
3. **Versioned Server Banners (`HDR-INFO-LEAK`)**: `Server` headers without version numbers (e.g., `Server: hardened-lab`) are not flagged as version leaks.
4. **Cookie Value Redaction (`CK-*`)**: Raw cookie values are replaced with `[REDACTED]` in evidence fields so reports do not leak session tokens.
5. **Graceful Error Separation**: Timeouts, connection failures, TLS handshake failures, and out-of-scope redirects are recorded in `errors` (`ScanError`) rather than crashing or generating false findings.

## 3. Check Catalog Summary
| Check ID | Category | Default Severity | Type |
| :--- | :--- | :--- | :--- |
| `HDR-HSTS` | headers | Low | `missing_control` / `weak_configuration` |
| `HDR-CSP` | headers | Low / Medium | `missing_control` / `weak_configuration` |
| `HDR-CLICKJACK` | headers | Low | `missing_control` / `weak_configuration` |
| `HDR-NOSNIFF` | headers | Low | `missing_control` / `weak_configuration` |
| `HDR-REFERRER` | headers | Info / Low | `missing_control` / `weak_configuration` |
| `HDR-PERMS` | headers | Info | `missing_control` |
| `HDR-CORS-WILDCARD` | headers | Low | `weak_configuration` |
| `HDR-INFO-LEAK` | headers | Info | `information_disclosure` |
| `CK-SECURE` | cookies | Low / Medium | `weak_configuration` |
| `CK-HTTPONLY` | cookies | Low / Medium | `weak_configuration` |
| `CK-SAMESITE` | cookies | Low / Medium | `weak_configuration` |
| `TLS-HTTPS-REDIRECT` | tls | Medium | `transport_risk` |
| `TLS-PROTO` | tls | Medium / High | `weak_configuration` |
| `TLS-CIPHER` | tls | Medium / High | `weak_configuration` |
| `TLS-CERT-EXPIRED` | tls | High | `transport_risk` |
| `TLS-CERT-NOT-YET-VALID` | tls | Medium | `transport_risk` |
| `TLS-CERT-EXPIRING` | tls | Low | `weak_configuration` |
| `TLS-CERT-HOSTNAME` | tls | High | `transport_risk` |
| `TLS-CERT-UNTRUSTED` | tls | Medium | `transport_risk` |
| `EP-TRACE` | endpoints | Low | `weak_configuration` |
| `EP-METHODS` | endpoints | Info | `weak_configuration` |
| `EP-ERROR-LEAK` | endpoints | Medium | `information_disclosure` |
| `EP-SECURITY-TXT` | endpoints | Info | `missing_control` |
