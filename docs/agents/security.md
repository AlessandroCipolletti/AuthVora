# Security

The threat model is [ADR 0021](../../adr/0021-threat-model.md). Password sessions are implemented: ids-only HS256 tokens, hashed storage, refresh rotation, and HttpOnly cookies. Google, Facebook, GitHub, and Apple sign-in are implemented: provider and subject storage, database state, PKCE, and exact redirect allowlists. Passkeys, TOTP, tenancy, and MCP are not. This page is the production secret checklist.

`authvora doctor` checks that the database is reachable, that the core migration is applied, and that `AUTHVORA_JWT_SECRET` is present and strong outside test mode. `node:sqlite` is a warning when `better-sqlite3` is not the driver. Doctor output redacts non-sqlite database URLs and never includes the JWT secret. See [Doctor](doctor.md).

## Production secrets

- Generate `AUTHVORA_JWT_SECRET` with high entropy. Doctor rejects short or weak values outside test mode. Rotation requires re-login. Stolen secret means forged HS256 tokens until rotation and session revoke.
- Set `AUTHVORA_TOTP_PEPPER` before enabling `totp`. It is not the JWT secret.
- OAuth client secrets and the Apple private key stay in host configuration. Doctor and `redactConfig` omit them. Do not log them. Tenant API key secrets are host-held when that feature ships. Webhook signing secrets are shown once and stored with AES-256-GCM under `AUTHVORA_WEBHOOK_ENCRYPTION_KEY` (not the JWT secret), because AuthVora must sign later deliveries. They are never logged.
- Never log JWT secrets, refresh tokens, reset or verification tokens, OTP codes, TOTP secrets, recovery codes, API keys, or webhook secrets.
- `authvora doctor` and `authvora inspect` must redact config (`redactConfig` / `redactValue`) when those commands exist. Do not paste unredacted doctor JSON into issues.
- Cookie mode: HttpOnly, Secure on HTTPS, SameSite=Lax. SameSite=None always sets Secure. Do not copy access tokens into `localStorage`.
- `login-abuse-protection` is not shipped yet, so public signup and login have no attempt cap. Enable it when that feature is `tested`.
- Leave CSRF on for `cookie` and `both` auth modes.
- Allowlist OAuth redirect URIs, post-login URLs, and MCP `returnUrl` values. Exact match.
- Webhook endpoints must be public https URLs. Loopback is only for local development (`AUTHVORA_WEBHOOKS_ALLOW_LOOPBACK`).
- Do not set `AUTHVORA_LOG_AUTH_EMAILS_TO_CONSOLE` or `AUTHVORA_SKIP_EMAIL_VERIFICATION` in production. Startup rejects both. The console flag prints verification and reset tokens. Development doctor warns. Verification and reset tokens are stored as SHA-256 hashes and are single use. Confirm clears the verification hash. A successful reset clears the reset hash and revokes every session for that user.

## What this page does not do yet

Doctor covers the database, migrations for enabled baselines, JWT secret strength, OAuth credentials, and the development warnings for auth-mail flags. It does not yet check WebAuthn or webhook keys. Password-session negatives are in `packages/authvora/test/identity.test.js`. Email verification and password reset negatives are in `email-verification.test.js` and `password-reset.test.js`. OAuth negatives (redirects, state, audience, unlink, redaction) are in `oauth.test.js`. The remaining ADR 0021 negatives land with their features.
