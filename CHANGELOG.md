# Changelog

## Unreleased

- `authvora migrate` applies the core identity baseline on sqlite, postgres, and mysql. The feature registry lists v1 ids. Core is always on. Optional features record an empty baseline until their SQL ships.
- Password signup, login, refresh, logout, verify, and `PATCH /v1/me` are implemented. Tokens are ids-only HS256 JWTs. The database stores hashes. Refresh rotates, and reuse revokes that session. `emailVerifiedAt` stays null. MCP is not implemented. `autoMigrate` defaults to false.
