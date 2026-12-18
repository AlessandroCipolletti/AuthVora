# ADR 0013: Import and UUID preservation

## Status

Accepted. Date: 2026-12-12.

## Context

Hosts that already have users and tenants cannot adopt AuthVora if every row gets a new id. Product foreign keys would break. Copying legacy session cookies into AuthVora would also import unknown token formats and skip the hash-storage rules in [ADR 0004](0004-session-and-cookies.md).

## Decision

1. `authvora import users|tenants|members` (JSON or NDJSON) upserts rows and **preserves caller-supplied UUIDs** for users, tenants, and memberships.
2. Password hashes import as bcrypt or Argon2id (`active` flag preserved). AuthVora does not rehash on import and does not accept plaintext. See [ADR 0024](0024-password-hash-algorithms.md).
3. OAuth identities import as `(provider, subject)` plus an email snapshot. Email-only identity rows are rejected.
4. **Do not import sessions**, access tokens, refresh tokens, or legacy cookies. After cutover the host forces a new login. That is a clean break onto HttpOnly cookies and hash storage.
5. Import is idempotent on unique email and on unique `(tenantId, userId)` for memberships.
6. Side-by-side tables are allowed: `authvora_*` in the same database URL as the host, same as Payvora and Filevora coexistence. Import does not run migrations by itself. The host runs `authvora migrate` first.
7. The public guide is a generic column map from host tables to `authvora_*`. It names no private product. Fixture tests use synthetic ids and emails.
8. A dual-read period is a host strategy: the host may verify an AuthVora session while legacy cookies expire. AuthVora does not read legacy cookies.
9. Import does not copy verification tokens, reset tokens, invite tokens, OTP codes, or API key secrets. The host rotates those after cutover. API key metadata may be imported only as a new AuthVora key the host distributes, not as a raw legacy secret written into the hash column.

## Consequences

- `import.users`, `import.tenants`, and `import.memberships` share validation with the CLI.
- Tests use anonymous fixtures. A host-application cutover is out of this repository.
- Users who imported must set a password, use OAuth, or use another enabled method. Their old session is dead.
