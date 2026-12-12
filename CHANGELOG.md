# Changelog

## Unreleased

- `authvora migrate` applies the core identity baseline on sqlite, postgres, and mysql. The feature registry lists v1 ids. Core is always on. Optional features record an empty baseline until their SQL ships.
- Password signup, login, refresh, logout, verify, and `PATCH /v1/me` are implemented. Tokens are ids-only HS256 JWTs. The database stores hashes. Refresh rotates, and reuse revokes that session. `emailVerifiedAt` stays null until email verification is enabled and the address is confirmed. MCP is not implemented. `autoMigrate` defaults to false.
- `email-verification` sends and confirms hashed single-use verification tokens, enforces a resend cooldown, and reports a grace lockout signal. `password-reset` always returns a generic request message, accepts a single-use hashed token, and revokes every session on success. Both require host `sendMail` unless the local console flag is set. Production rejects that flag and `AUTHVORA_SKIP_EMAIL_VERIFICATION`.
- Google, Facebook, GitHub, and Apple sign-in use provider and subject, database OAuth state, PKCE, and exact redirect allowlists. `GET /v1/login-methods` reports which methods are listed and configured. `oauth-google`, `oauth-facebook`, `oauth-github`, and `oauth-apple` share one migration baseline. Passkeys, TOTP, and tenancy are not implemented.
