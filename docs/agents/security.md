# Security

The threat model is [ADR 0021](../../adr/0021-threat-model.md). Signup, sessions, and OAuth controls are not implemented yet. This page is the production secret checklist agents must follow once the host turns AuthVora on.

`authvora doctor` checks that the database is reachable, that the core migration is applied, and that `AUTHVORA_JWT_SECRET` is present and strong outside test mode. `node:sqlite` is a warning when `better-sqlite3` is not the driver. Doctor output redacts non-sqlite database URLs and never includes the JWT secret. See [Doctor](doctor.md).

## Production secrets

- Generate `AUTHVORA_JWT_SECRET` with high entropy. Doctor rejects short or weak values outside test mode. Rotation requires re-login. Stolen secret means forged HS256 tokens until rotation and session revoke.
- Set `AUTHVORA_TOTP_PEPPER` before enabling `totp`. It is not the JWT secret.
- OAuth client secrets, the Apple private key, and tenant API key secrets are host-held. They appear once at creation, then only as hashes. Webhook signing secrets are shown once and stored with AES-256-GCM under `AUTHVORA_WEBHOOK_ENCRYPTION_KEY` (not the JWT secret), because AuthVora must sign later deliveries. They are never logged.
- Never log JWT secrets, refresh tokens, reset or verification tokens, OTP codes, TOTP secrets, recovery codes, API keys, or webhook secrets.
- `authvora doctor` and `authvora inspect` must redact config (`redactConfig` / `redactValue`) when those commands exist. Do not paste unredacted doctor JSON into issues.
- Cookie mode: HttpOnly, Secure on HTTPS, SameSite=Lax. Do not copy access tokens into `localStorage`.
- Enable `login-abuse-protection` on any public login, reset, or OTP route.
- Leave CSRF on for `cookie` and `both` auth modes.
- Allowlist OAuth redirect URIs, post-login URLs, and MCP `returnUrl` values. Exact match.
- Webhook endpoints must be public https URLs. Loopback is only for local development (`AUTHVORA_WEBHOOKS_ALLOW_LOOPBACK`).
- Do not set `AUTHVORA_LOG_AUTH_EMAILS_TO_CONSOLE` or `AUTHVORA_SKIP_EMAIL_VERIFICATION` in production.

## What this page does not do yet

Doctor covers the database, core migrations, and JWT secret strength. It does not yet check OAuth credentials, WebAuthn, or webhook keys. Negative tests required by ADR 0021 land with the features they cover.
