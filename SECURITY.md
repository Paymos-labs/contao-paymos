# Security Policy

## Reporting a Vulnerability

Paymos Labs takes the security of `paymos/contao-paymos-bundle` seriously.

If you discover a security vulnerability in this Contao 5 bundle, please report it responsibly to **security@paymos.io** rather than opening a public GitHub issue.

Please include:

- A clear description of the issue and affected files or versions
- Steps to reproduce or a minimal proof of concept
- Any suggested remediation if known

We acknowledge reports promptly and coordinate disclosure once a fix is verified and released.

## Security Design Highlights

- **Single Canonical API Origin:** Outbound Merchant API requests are strictly host-locked to `https://api.paymos.io` over TLS 1.2+ with peer/host verification enabled, HTTP redirects disabled, and a 2 MiB response size cap.
- **Canonical HMAC-SHA256 Signing:** Signs `{timestamp}\n{METHOD}\n{path}\n{query}\n{body_sha256_hex_or_empty}` with empty string `""` for body-less requests; rejects widget keys (`wgt_*`) and live/test environment mismatches fail-closed.
- **Fail-Closed Zero-Oracle Webhook Verification:** Verifies `X-Webhook-Signature` (`t={unix},v1={64-lower-hex}`) against the exact raw UTF-8 payload using `hash_equals()`, supports dual-secret rotation and up to 10 `v1` signatures per header, enforces a 1-3600s replay window (default 300s), caps raw bodies at 2 MiB (`413`), rejects duplicate signature headers, and emits a uniform RFC 9457 `401 invalid_webhook_signature` response with zero secret-presence or timestamp-window oracle.
- **Secret Redaction & RFC 9457 Problem Details:** All error responses use `application/problem+json; charset=utf-8` with `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`, automatic credential scrubbing, and zero raw exception message leaks.

For Paymos webhook verification and error code references, see [Webhook Verification](https://paymos.io/docs/webhooks/verify) and [Error Codes](https://paymos.io/docs/errors/codes).
