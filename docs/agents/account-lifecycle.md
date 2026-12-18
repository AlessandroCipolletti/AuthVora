# Account lifecycle

Feature `account-lifecycle` is `tested`. Enable it with `features: ['account-lifecycle']`. There is no table and no `AUTHVORA_*` env key. The flags already live on `authvora_users`.

These methods are for the host process. They take a user id. HTTP exposes only the export.

| Method | Effect |
| --- | --- |
| `users.disable` | Sets `disabled`, revokes sessions, emits `user.disabled` |
| `users.blacklist` | Sets `blacklisted` and revokes sessions |
| `users.softDelete` | Sets `deletedAt`, revokes sessions, emits `user.soft_deleted`, then `onUserDeleted` with `mode: 'soft'` |
| `users.hardDelete` | Removes that user's AuthVora rows, emits `user.hard_deleted` to `onEvent`, then `onUserDeleted` with `mode: 'hard'` |
| `users.exportGdpr` | Returns `{ user, sessions, identities, emailChange }` |

A disabled, blacklisted, or soft-deleted user cannot sign in. A still-valid token for a revoked session is `SESSION_REVOKED`. A correct password is `ACCOUNT_DISABLED`. Soft delete keeps the email, so a new signup with that address is `EMAIL_IN_USE`. Calling disable, blacklist, or soft delete again is `{ ok: true }` and does not emit a second event.

Hard delete removes the user, passwords, sessions, OAuth identities, passkeys, TOTP rows, email login codes, memberships, and that user's audit rows. A tenant they founded is deleted when they are the only member, including its key. If another member remains, hard delete throws `INVALID_INPUT` and changes nothing. Transfer the founder first. After a successful hard delete, the email can be used again. The deletion event is delivered to hooks and is not left in `authvora_audit_logs`.

`onUserDeleted` receives `{ user, mode }`. `user` has no password hash or token. The hook runs after commit. A throw does not roll the delete back, and the caller receives that error. It is not reported as a database failure. Calling soft delete again after that returns `{ ok: true }` and does not call the hook a second time.

## GDPR export

`GET /v1/me/export` exports the signed-in user. The body is the same as `users.exportGdpr`.

`user` is the profile, including the disabled, deleted, and blacklist flags. `sessions` are id, expiry, ip, user agent, label, and timestamps. `identities` are OAuth provider, subject, email, and `createdAt` when that table exists, otherwise `[]`. `emailChange` is `{ newEmail, expiresAt }` while a change is pending, and `null` otherwise. It does not include the confirmation token. The export does not include password hashes, token hashes, API key secrets, TOTP secrets, or host product rows.

The feature off response is `FEATURE_DISABLED` (404).

## Stop

- Do not invent a second user table for deletion flags.
- Do not log export bodies that you have joined with secrets.
- Do not call Payvora from these methods. Cancel billing in `onUserDeleted`.
