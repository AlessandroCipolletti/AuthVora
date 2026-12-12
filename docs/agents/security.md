# Security

The threat model is [ADR 0021](../../adr/0021-threat-model.md). Password sessions are implemented: ids-only HS256 tokens, hashed storage, refresh rotation, and HttpOnly cookies. Google, Facebook, GitHub, and Apple sign-in are implemented: provider and subject storage, database state, PKCE, and exact redirect allowlists. Passkeys bind the ceremony to the configured RP id and origin. TOTP secrets are AES-256-GCM under `AUTHVORA_TOTP_PEPPER`, and recovery codes, email OTP codes, and invite tokens are SHA-256 hashes. MCP is not. This page is the production secret checklist.

`authvora doctor` checks that the database is reachable, that the core migration is applied, and that `AUTHVORA_JWT_SECRET` is present and strong outside test mode. `node:sqlite` is a warning when `better-sqlite3` is not the driver. Doctor output redacts non-sqlite database URLs and never includes the JWT secret. See [Doctor](doctor.md).

## Production secrets

- Generate `AUTHVORA_JWT_SECRET` with high entropy. Doctor rejects short or weak values outside test mode. Rotation requires re-login. Stolen secret means forged HS256 tokens until rotation and session revoke.
- Set `AUTHVORA_TOTP_PEPPER` before enabling `totp`. It is not the JWT secret.
- OAuth client secrets and the Apple private key stay in host configuration. Doctor and `redactConfig` omit them. Do not log them. Tenant API keys are SHA-256 hashes. Rotate returns the plaintext once, and that value is never logged. Webhook signing secrets are shown once and stored with AES-256-GCM under `AUTHVORA_WEBHOOK_ENCRYPTION_KEY` (not the JWT secret), because AuthVora must sign later deliveries. They are never logged.
- Never log JWT secrets, refresh tokens, reset or verification tokens, OTP codes, TOTP secrets, recovery codes, invite tokens, API keys, or webhook secrets.
- `authvora doctor` and `authvora inspect` must redact config (`redactConfig` / `redactValue`) when those commands exist. Do not paste unredacted doctor JSON into issues.
- Cookie mode: HttpOnly, Secure on HTTPS, SameSite=Lax. SameSite=None always sets Secure. Do not copy access tokens into `localStorage` or `sessionStorage`. Bearer clients send `Authorization` and do not need `X-Authvora-CSRF`. See [Auth modes](auth-modes.md).
- Enable `login-abuse-protection` before production. It stores hashed email and client-IP counters for password login, password reset, and one-time codes. Defaults are 10 failures in 15 minutes. A lock expires on its own. Reset and OTP requests stay generic and do not send mail while locked. A successful sign-in clears that email's counter and leaves the IP counter in place. See [Login abuse](login-abuse.md).
- Overwrite `X-Forwarded-For` at the edge before it reaches AuthVora. The adapter uses the first entry as the client IP. A browser-supplied value can skip the IP limit or lock another address.
- Leave CSRF on for `cookie` and `both`. Mutating routes need `X-Authvora-CSRF`. `GET` does not. Bearer mode leaves the check off.
- `captchaVerify` is optional. Wire it before signup, login, and email OTP request when the host has a CAPTCHA vendor. AuthVora does not ship one.
- Allowlist OAuth redirect URIs, post-login URLs, and MCP `returnUrl` values. Exact match.
- Webhook endpoints must be public https URLs. Loopback is only for local development (`AUTHVORA_WEBHOOKS_ALLOW_LOOPBACK`).
- Do not set `AUTHVORA_LOG_AUTH_EMAILS_TO_CONSOLE` or `AUTHVORA_SKIP_EMAIL_VERIFICATION` in production. Startup rejects both. The console flag prints verification, reset, email OTP, and invite tokens. Development doctor warns. Those values are stored as SHA-256 hashes. Confirm clears the verification hash. A successful reset clears the reset hash and revokes every session for that user. With the console flag off, AuthVora does not write those secrets to the log. Invite mail is optional. Without `sendMail` or the console flag, the invite token is returned once in the HTTP body and is not logged.

## What this page does not do yet

Doctor covers the database, migrations for enabled baselines, JWT secret strength, OAuth credentials, the WebAuthn relying party, email OTP mail, the TOTP pepper, the login-abuse warning, and the development warnings for auth-mail flags. It does not yet check webhook keys. Password-session negatives are in `packages/authvora/test/identity.test.js`. Email verification and password reset negatives are in `email-verification.test.js` and `password-reset.test.js`. OAuth negatives are in `oauth.test.js`. Passkey, TOTP, and email OTP negatives are in `passkeys.test.js`, `totp.test.js`, and `email-otp.test.js`. Tenancy negatives, including hashed invites, are in `tenancy.test.js`. API key, session revoke, admin, and GDPR negatives are in `lifecycle.test.js`. Abuse thresholds, lock recovery, and cookie-versus-bearer CSRF are in `abuse.test.js`. Unexpected error text redacts a full `avk_` secret. The remaining ADR 0021 negatives land with MCP.
