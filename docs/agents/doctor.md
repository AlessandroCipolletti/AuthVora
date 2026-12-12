# Doctor

`authvora doctor` prints JSON and exits 1 when an error check fails.

Checks:

1. **Database.** The URL opens and `SELECT 1` succeeds. Sqlite reports `better-sqlite3` or `node:sqlite`. Postgres and MySQL report the dialect. A missing driver (`pg` or `mysql2`) fails this check.
2. **Migrations.** The core baseline is applied and every core table exists. Pending baselines fail the command. `authvora migrate status` lists the same baselines and exits 0 even when some are pending.
3. **JWT secret.** Outside test mode, `AUTHVORA_JWT_SECRET` must be set and not short or low-entropy. Production fails the command (`JWT_SECRET_MISSING` or `JWT_SECRET_WEAK`). Development warns and can still exit 0. Test mode skips this check. Signup, login, refresh, and verify refuse a missing or weak secret in both development and production. Test mode is the only mode that will sign with a short secret.
4. **Auth mail flags.** `AUTHVORA_LOG_AUTH_EMAILS_TO_CONSOLE` and `AUTHVORA_SKIP_EMAIL_VERIFICATION` are rejected at startup in production (`INVALID_CONFIG`), so doctor does not run with them there. In development, doctor warns with `AUTH_EMAILS_CONSOLE` and `SKIP_EMAIL_VERIFICATION` and can still exit 0. Test mode skips this check.
5. **OAuth.** A listed provider without credentials is an error, `OAUTH_CREDENTIALS_MISSING`. A listed and configured provider is `OAUTH_READY` and does not fail the command. A feature that is on while the method is not listed warns `OAUTH_METHOD_UNLISTED`. Production warns `GITHUB_UNVERIFIED_EMAIL` when GitHub accepts unverified addresses, and `OAUTH_INSECURE_REDIRECT` when a redirect or return URL uses `http://`. Those warnings can still exit 0. Doctor JSON does not include client secrets or the Apple private key.
6. **Passkeys.** A listed `passkey` method without an RP id and origin is `WEBAUTHN_RP_MISSING` and fails the command. A listed and configured relying party is `WEBAUTHN_READY`. A derived RP id or origin warns `WEBAUTHN_RP_DERIVED`. A mismatched pair warns `WEBAUTHN_RP_MISMATCH` in development. Production throws `INVALID_CONFIG` at startup instead. A `passkeys` feature that is on while `passkey` is not listed warns `PASSKEY_METHOD_UNLISTED`.
7. **Email OTP.** A listed `email_otp` method without `sendMail` or the console flag is `EMAIL_OTP_MAIL_MISSING` and fails the command. A listed method that can send mail is `EMAIL_OTP_READY`. The feature on without the method listed warns `EMAIL_OTP_METHOD_UNLISTED`.
8. **TOTP pepper.** Outside test mode, `AUTHVORA_TOTP_PEPPER` must be set and not short or low-entropy when `totp` is enabled. Production fails with `TOTP_PEPPER_MISSING` or `TOTP_PEPPER_WEAK`. Development warns and can still exit 0. The feature on without `totp` in `secondFactors` warns `TOTP_FACTOR_UNLISTED`. Doctor JSON reports `hasTotpPepper` and never the pepper.
9. **Login abuse.** Outside test mode, a host without `login-abuse-protection` warns `LOGIN_ABUSE_DISABLED` and can still exit 0. The warning tells the host that public login, reset, and one-time-code routes have no shared attempt counter. Doctor JSON reports `loginAbuseMaxFailures`, `loginAbuseWindowMinutes`, and `hasCaptchaVerify`. It does not include CAPTCHA tokens.
10. **MCP public base.** Outside test mode, `mcp-oauth` without `mcp.publicBaseUrl` warns `MCP_PUBLIC_BASE_MISSING` and can still exit 0. Discovery then uses the request origin. Doctor JSON reports `mcpScopes`, `mcpPublicBaseUrl`, `mcpLoginUrl`, and `mcpRedirectOrigins`. Those values are not secrets. It does not include client secrets, authorization codes, or refresh tokens.

`node:sqlite` adds warning `SQLITE_DRIVER_FALLBACK`. That warning does not by itself fail the command. File databases use WAL.

The report includes `config` from `redactConfig`. Sqlite URLs are shown. Every other database URL is `redacted`. The JWT secret is only `hasJwtSecret`. MCP public settings are included and are not secrets. Do not log session tokens, password hashes, client secrets, or the raw JWT secret next to this report.

`authvora features list` does not need a database. `features enable` and `features disable` are not implemented yet.
