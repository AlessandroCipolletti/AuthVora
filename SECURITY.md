# Security

Report a vulnerability privately to the maintainer. Do not open a public issue that includes a live secret, a session token, a password, an OTP code, or a working bypass.

The threat model is [ADR 0021](adr/0021-threat-model.md). The operator checklist is [docs/agents/security.md](docs/agents/security.md).

- `AUTHVORA_JWT_SECRET` stays on the server. Doctor rejects a weak secret outside test mode. An EdDSA private key stays on signing processes and is never logged.
- Access and refresh tokens are stored as hashes. Cookie mode is HttpOnly. Do not copy access tokens into `localStorage`.
- Cookie and `both` mutations require `X-Authvora-CSRF`.
- OAuth redirect URIs and post-login URLs are exact allowlists.
- Password reset, email verification, email OTP, invite tokens, and recovery codes are stored as hashes. Email OTP codes are 6 digits and last 5 minutes.
- TOTP secrets are encrypted with `AUTHVORA_TOTP_PEPPER`.
- Tenant API keys and webhook signing secrets are shown once. Logs and doctor output must not include them. `redactConfig` is the redaction path.
- Webhook targets must be public https URLs. Loopback is a development flag.
- `authvora import` does not accept sessions, plaintext passwords, or token secrets.

Do not set `AUTHVORA_LOG_AUTH_EMAILS_TO_CONSOLE` or `AUTHVORA_SKIP_EMAIL_VERIFICATION` in production. Startup rejects both.
