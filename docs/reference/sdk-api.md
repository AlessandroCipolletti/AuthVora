# SDK API

Import `createAuthvora` from `authvora/server`. The methods below are the password and session surface. Other methods on the object are not part of this step.

Call `migrate()` before signup. `autoMigrate` defaults to false.

## `users`

### `users.signup(input, context?)`

`input`: `email`, `password`, optional `firstName`, `lastName`, `preferredLanguage`, `acceptedTermsAndPrivacy`.

Returns an issued session. `user.emailVerifiedAt` is null. `termsAcceptedAt` is set when acceptance is true, including when `requireAcceptedTerms` is false.

### `users.login(input, context?)`

`input`: `email`, `password`. Email is trimmed and lowercased. Always mints a new session id.

### `users.updateProfile(userId, input)`

`input` may set `firstName`, `lastName`, and `preferredLanguage`. `null` clears a field. Email and password are rejected. A disabled, deleted, or blacklisted user is rejected.

### `users.get(userId)`

Returns the user, including disabled users, or `null`.

### `users.changePassword(input)`

`input`: `userId`, `currentPassword`, `newPassword`. Replaces the active bcrypt hash, keeps the configured inactive history, and revokes every session for that user.

## `sessions`

### `sessions.refresh(refreshToken, context?)`

Returns a new access token and a new refresh token for the same session id. The presented refresh token cannot be used again. If it is presented again, that session is revoked.

### `sessions.logout(token, context?)`

Accepts an access or refresh token. An unexpired access token revokes that session when its hash is stored. An unexpired refresh token revokes that session even after rotation. Expired, unknown, and unsigned tokens return `{ ok: true }` and do not revoke. HTTP logout tries the access token and the refresh token, then clears cookies.

### `sessions.verifyAccess(accessToken)`

Returns `{ user, sessionId, tenantId: null, role: null }` after checking the signature, the access-token hash, the session row, and the user row. Expired tokens throw `SESSION_EXPIRED`. Revoked sessions throw `SESSION_REVOKED`. A disabled, deleted, or blacklisted user throws `ACCOUNT_DISABLED`.

### `sessions.create(input)`

Host-process only. Mints a session for `userId` without checking a password. Optional `amr` is a list of method ids such as `password`. Disabled users are rejected.

### `sessions.listForUser(userId)`

Session metadata: id, expiry, disabled, revokedAt, ip, userAgent, label, timestamps. No token hashes.

### `sessions.revoke(sessionId)`

### `sessions.revokeAllForUser(userId)`

HTTP list and delete routes are not mounted yet. These methods are for the host process.

## Issued session

```ts
{
  accessToken: string
  refreshToken: string
  sessionId: string
  user: AuthvoraUser
  tenantId: string | null
  role: string | null
}
```

`enrichSession` may add fields. It cannot replace `accessToken`, `refreshToken`, `user`, or `sessionId`.

`context` is `{ ip, userAgent, label }`. The HTTP handler fills it from `X-Forwarded-For`, `User-Agent`, and `X-Authvora-Session-Label`.

## `createAuthvoraHandler({ authvora, basePath?, csrf?, secure? })`

From `authvora/http`. Returns `(request: Request) => Promise<Response>`. See [REST API](rest-api.md) and [Host integration](../agents/host-integration.md).

`transport()` on the AuthVora instance returns the non-secret cookie and TTL settings the handler uses. `redactedConfig()` never includes the JWT secret.
