# Manual Verification & Limitations Report

## 1. Distinguishing Missing Controls from Confirmed Exploitable Vulnerabilities
Automated header, cookie, and TLS scanners observe **configuration posture**, not full application exploitability:
- **Missing Control (Defense-in-Depth Gap)**: Missing `Content-Security-Policy` or `X-Frame-Options` indicates that a browser-side safety net is absent. It does **not** prove XSS or clickjacking exists.
- **Confirmed Misconfiguration**: Expired certificates, unencrypted HTTP responses, `Set-Cookie` without `HttpOnly`/`Secure`, or stack traces returned on a 404 probe are directly observed facts in protocol/HTTP output.
- **Confirmed Exploitable Vulnerability (Out of Scope for Automated Tool)**: Proving account takeover via XSS + missing `HttpOnly`, or CSRF + missing `SameSite`, requires manual testing against authenticated workflows.

## 2. Manual Verification Checklist
| Finding Category | What the Tool Proves | Required Manual Verification Step |
| :--- | :--- | :--- |
| **Missing / Weak CSP (`HDR-CSP`)** | Header absent or permits `unsafe-inline`/`*`. | Test input reflection/DOM sinks manually to confirm whether an XSS payload executes; evaluate nonce/hash feasibility. |
| **Missing Anti-Framing (`HDR-CLICKJACK`)** | Neither `X-Frame-Options` nor `frame-ancestors` is set. | Load target in an `<iframe>` on a local PoC page and verify whether sensitive state-changing UI actions can be framed. |
| **Cookie Attributes (`CK-*`)** | `Secure`, `HttpOnly`, or `SameSite` missing on `Set-Cookie`. | Confirm whether the cookie carries authentication/session state (`session_id` vs non-sensitive UI preferences) and check CSRF token coverage. |
| **Untrusted Certificate (`TLS-CERT-UNTRUSTED`)** | System trust store rejected the certificate chain. | Expected in isolated local labs using self-signed certs; in staging/production, verify CA chain and intermediate certs. |
| **HTTP Methods (`EP-TRACE`, `EP-METHODS`)** | `TRACE` echoed or `OPTIONS` listed `PUT`/`DELETE`. | Verify whether reverse proxies block `TRACE` and whether `PUT`/`DELETE` enforce authentication and authorization. |
| **Verbose Error Page (`EP-ERROR-LEAK`)** | Stack trace / framework debug string returned on 404. | Inspect whether internal paths, environment details, or interactive debug consoles (e.g., Werkzeug PIN) are reachable. |

## 3. Known Technical Limitations
1. **Unauthenticated Single-Origin Scope**: The scanner inspects the provided URL(s) and well-known paths without crawling authenticated multi-step workflows, Single-Page Application (SPA) routes, or login-gated cookies.
2. **OpenSSL Host Policy Constraints on TLS Probes**: Python's `ssl` module relies on the host OpenSSL library; on modern Linux distributions where TLS 1.0/1.1 is disabled at the OpenSSL configuration level, legacy protocol probes cannot handshake even if the remote server supports them.
3. **Cipher Suite Enumeration Depth**: Python `ssl` reports the single cipher suite negotiated during handshake rather than enumerating every weak cipher suite accepted by the server.
4. **No Active Exploitation**: By design, the tool does not inject XSS/SQLi payloads, brute-force paths, or send destructive state-changing requests.
