# Changelog

## Unreleased

- `authvora migrate` applies the core identity baseline on sqlite, postgres, and mysql. The feature registry lists v1 ids. Core is always on. A feature records an empty baseline until its SQL ships.
- Password signup, login, refresh, logout, verify, and `PATCH /v1/me` are implemented. Tokens are ids-only HS256 JWTs. The database stores hashes. Refresh rotates, and reuse revokes that session. `emailVerifiedAt` stays null until email verification is enabled and the address is confirmed. MCP is not implemented. `autoMigrate` defaults to false.
- `email-verification` sends and confirms hashed single-use verification tokens, enforces a resend cooldown, and reports a grace lockout signal. `password-reset` always returns a generic request message, accepts a single-use hashed token, and revokes every session on success. Both require host `sendMail` unless the local console flag is set. Production rejects that flag and `AUTHVORA_SKIP_EMAIL_VERIFICATION`.
- Google, Facebook, GitHub, and Apple sign-in use provider and subject, database OAuth state, PKCE, and exact redirect allowlists. `GET /v1/login-methods` reports which methods are listed and configured. `oauth-google`, `oauth-facebook`, `oauth-github`, and `oauth-apple` share one migration baseline.
- Passkeys, TOTP, and email OTP are implemented. Passkey ceremonies reject a wrong origin or RP id. TOTP secrets are encrypted with `AUTHVORA_TOTP_PEPPER`, recovery codes and email codes are SHA-256 hashes, and a required second factor cannot be skipped. Email OTP codes are 6 digits and expire after 5 minutes.
- Tenancy is implemented. Signup can create a personal tenant. Invite tokens are SHA-256 hashes with a 48-hour lifetime. `toPayvoraAuthenticate` maps a tenant onto Payvora's `authenticate` result without importing Payvora. `transferFounder` does not call Payvora.
