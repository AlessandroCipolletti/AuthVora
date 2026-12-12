# SDK API

Import `createAuthvora` from `authvora/server`. Password sessions, email verification, and password reset are the methods below. OAuth, passkeys, TOTP, tenancy, and MCP are not part of this surface yet.

`createFakeMailer` from `authvora/testing` records `sendMail` payloads for tests and recipes.

Call `migrate()` before signup. `autoMigrate` defaults to false.

## `users`

### `users.signup(input, context?)`

`input`: `email`, `password`, optional `firstName`, `lastName`, `preferredLanguage`, `acceptedTermsAndPrivacy`.

Returns an issued session. `termsAcceptedAt` is set when acceptance is true, including when `requireAcceptedTerms` is false. `emailVerifiedAt` is null unless `email-verification` is enabled and `skipEmailVerification` is true. With the feature on and skip off, signup also sends `email_verification` mail.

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

When `email-verification` is enabled, the result also includes `emailVerificationLockout` and `emailVerificationHoursRemaining`. Verify does not throw when the grace window has ended.

### `sessions.create(input)`

Host-process only. Mints a session for `userId` without checking a password. Optional `amr` is a list of method ids such as `password`. Disabled users are rejected.

### `sessions.listForUser(userId)`

Session metadata: id, expiry, disabled, revokedAt, ip, userAgent, label, timestamps. No token hashes.

### `sessions.revoke(sessionId)`

### `sessions.revokeAllForUser(userId)`

HTTP list and delete routes are not mounted yet. These methods are for the host process.

## `email`

Present on every instance. Calls throw `FEATURE_DISABLED` until `email-verification` is enabled. See [Email verification](../agents/email-verification.md).

### `email.confirm(token, context?)`

Returns an issued session. Success sets `emailVerifiedAt` and clears the token. A second use of that token is `INVALID_VERIFICATION_TOKEN`.

### `email.send(accessToken)`

Sends another verification message for the access token's user. Returns `{ message, retryAfterSeconds }`. Too soon is `RESEND_COOLDOWN`.

### `email.lockoutStatus(userId)`

Returns `{ lockout, hoursRemaining }` using the configured grace and `now`.

`isEmailVerificationLockout(user, { graceHours }, now?)` and `assertEmailVerificationUnlocked(user, { graceHours }, now?)` are pure helpers. The assert throws `EMAIL_NOT_VERIFIED_LOCKOUT`.

## `password`

Present on every instance. Calls throw `FEATURE_DISABLED` until `password-reset` is enabled. See [Password reset](../agents/password-reset.md).

### `password.requestReset(email)`

Returns `{ message }`. The message does not depend on whether the account exists.

### `password.reset({ token, password })`

Returns `{ ok: true }`. Replaces the password and revokes every session for that user.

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
