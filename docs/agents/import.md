# Import

`authvora import` copies existing users, tenants, and members into `authvora_*` tables. It preserves caller-supplied ids and bcrypt or Argon2id password hashes. It does not rehash. It does not create sessions, send mail, or emit events. Decision: [ADR 0013](../../adr/0013-import-uuids.md) and [ADR 0024](../../adr/0024-password-hash-algorithms.md). Column map: [import guide](../guides/import-existing-users.md).

## When to use it

Use it when the host already has user and tenant ids that other tables reference. New applications should call `users.signup` instead. Do not write a second user table. Do not copy legacy session cookies.

## Commands

Run `authvora migrate` first. Import does not migrate.

```text
authvora import users --file users.json
authvora import tenants --file tenants.json
authvora import members --file members.json
```

`--file` is JSON (an array, one object, or `{ "users": [...] }`) or NDJSON. `--features` replaces `AUTHVORA_FEATURES` for that command. The same methods exist on `auth.import.users`, `auth.import.tenants`, and `auth.import.members`.

Order is users, then tenants, then members. A second run of the same file updates in place. Users match on id and on email. Memberships match on `(tenantId, userId)`.

## What is stored

- User id, normalized email, name, language, terms time, `emailVerifiedAt`, disabled, deleted, blacklisted, and `isAdmin`.
- Password rows: `passwordHash` must be bcrypt (`$2a$`, `$2b$`, or `$2y$`) or Argon2id (`$argon2id$`). `active: true` marks the current password. At most one active password per user. A top-level `passwordHash` means one active password. `$argon2i$`, `$argon2d$`, and plaintext `password` are rejected.
- OAuth identities: `provider` plus `subject`, and an optional email snapshot. Email alone is rejected. Enable one oauth feature so the shared identity table exists.
- Tenant id, name, and `founderUserId`. The founder user must already exist. Enable `tenancy`.
- Membership id, `tenantId`, `userId`, and `role` (`owner` or `member`).

Emails are trimmed and lowercased. Import does not copy verification tokens, reset tokens, invite tokens, OTP codes, API key secrets, or sessions. If the file contains those fields, the command fails and writes nothing for that call.

## After import

Users sign in again with an enabled method. Their old session is dead. The host may keep reading the legacy cookie until it expires, then trust only the AuthVora session. AuthVora does not read that cookie.

`import` returns `{ kind, read, created, updated }`. It does not return hashes or tokens.
