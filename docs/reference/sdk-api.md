# SDK API

Import `createAuthvora` from `authvora/server`. Password sessions, email verification, password reset, login-method discovery, Google, Facebook, GitHub, and Apple sign-in, passkeys, TOTP, email OTP, tenancy, tenant API keys, account lifecycle, admin user search, login abuse protection, and MCP OAuth are the methods below. `toPayvoraAuthenticate` is exported from the same module and from `authvora/types`.

`createTestContext()` from `authvora/testing` opens `sqlite::memory:` in test mode with `autoMigrate: true` and returns that instance plus a fake mailer, FakeOAuth, FakeWebAuthn, and `totpCode`. `createFakeMailer` records `sendMail` payloads for tests and recipes. `createFakeOAuth()` answers the four providers without the network. Pass `transport: fake.transport` on `oauth`. Production rejects that transport. `createFakeWebAuthn({ origin })` signs passkey ceremonies. `totpCode(base32Secret, now, windowStep)` returns a TOTP code. `createCookieJar()` stores `Set-Cookie` lines for the next request.

Call `migrate()` before signup. `autoMigrate` defaults to false. `import.users`, `import.tenants`, and `import.members` upsert existing rows after migrate. They are documented with the CLI. Import does not mint a session.

## `users`

### `users.signup(input, context?)`

`input`: `email`, `password`, optional `firstName`, `lastName`, `preferredLanguage`, `acceptedTermsAndPrivacy`.

Returns an issued session, or throws `MFA_REQUIRED` when TOTP policy still requires a challenge. `termsAcceptedAt` is set when acceptance is true, including when `requireAcceptedTerms` is false. `emailVerifiedAt` is null unless `email-verification` is enabled and `skipEmailVerification` is true. With the feature on and skip off, signup also sends `email_verification` mail. Signing up again with that same unverified active email rotates the token, sends another message, and returns a session for the same user when the password matches. The stored password stays the same. A different password is `EMAIL_IN_USE` and does not rotate the token. A verified duplicate is `EMAIL_IN_USE`. With login abuse protection on, a wrong password on that retry counts as a failed login, and an active lock returns `ACCOUNT_TEMPORARILY_LOCKED` instead of a session.

### `users.login(input, context?)`

`input`: `email`, `password`. Email is trimmed and lowercased. `context` may set `ip`, `userAgent`, `label`, and `captchaToken`. Mints a new session id, or throws `MFA_REQUIRED` when TOTP policy still requires a challenge. The `mfaToken` on that error is not an access token. With `login-abuse-protection` on, a locked email or client IP throws `ACCOUNT_TEMPORARILY_LOCKED` and does not mint a session. Before the lock, unknown emails and wrong passwords both throw `INVALID_CREDENTIALS`.

### `users.updateProfile(userId, input)`

`input` may set `firstName`, `lastName`, and `preferredLanguage`. `null` clears a field. Email and password are rejected. A disabled, deleted, or blacklisted user is rejected.

### `users.get(userId)`

Returns the user, including disabled users, or `null`.

### `users.changePassword(input)`

`input`: `userId`, `currentPassword`, `newPassword`. Replaces the active password hash, keeps the configured inactive history, and revokes every session for that user. The new hash uses the selected algorithm.

### `users.disable(userId, context?)`, `users.blacklist(userId, context?)`, `users.softDelete(userId, context?)`, `users.hardDelete(userId, context?)`, `users.exportGdpr(userId)`

Present on every instance. Calls throw `FEATURE_DISABLED` until `account-lifecycle` is enabled. `exportGdpr` adds `emailChange` with the pending address and no token, or `null`. See [Account lifecycle](../agents/account-lifecycle.md).

## `sessions`

### `sessions.refresh(refreshToken, context?)`

Returns a new access token and a new refresh token for the same session id. The presented refresh token cannot be used again. If it is presented again, that session is revoked.

### `sessions.logout(token, context?)`

Accepts an access or refresh token. An unexpired access token revokes that session when its hash is stored. An unexpired refresh token revokes that session even after rotation. Expired, unknown, and unsigned tokens return `{ ok: true }` and do not revoke. HTTP logout tries the access token and the refresh token, then clears cookies.

### `sessions.verifyAccess(accessToken, options?)`

Returns `{ user, sessionId, tenantId, role }` after checking the signature, the access-token hash, the session row, and the user row. HS256 and EdDSA both do this. A valid signature is not enough when the account is disabled. With tenancy off, `tenantId` and `role` are null. With tenancy on, the result uses the session tenant unless `options.tenantId` is set. That option matches `X-Authvora-Tenant-Id` and does not rewrite the session. Expired tokens throw `SESSION_EXPIRED`. Revoked sessions throw `SESSION_REVOKED`. A disabled, deleted, or blacklisted user throws `ACCOUNT_DISABLED`.

When `email-verification` is enabled, the result also includes `emailVerificationLockout` and `emailVerificationHoursRemaining`. Verify does not throw when the grace window has ended.

### `sessions.create(input)`

Host-process only. Mints a session for `userId` without checking a password. Optional `amr` is a list of method ids such as `password`. Disabled users are rejected.

### `sessions.listForUser(userId)`

Session metadata: id, expiry, disabled, revokedAt, ip, userAgent, label, timestamps. No token hashes. `GET /v1/sessions` returns `{ currentSessionId, sessions }` and sets `current: true` on the caller's session.

### `sessions.revoke(sessionId, context?)`

Revokes one session by id. This does not check which user owns it. Host HTTP uses `revokeForUser`.

### `sessions.revokeForUser(userId, sessionId, context?)`

Revokes that session when it belongs to `userId`. Another user's session is `NOT_FOUND`. `DELETE /v1/sessions/:id` uses this. A disabled session returns `{ revoked: false }`.

### `sessions.revokeAllForUser(userId, options?, context?)`

`options.exceptSessionId` leaves that session. `DELETE /v1/sessions` leaves the current session. `?all=true` or `?all=1` includes it. Cookie and `both` deletes require `X-Authvora-CSRF`.

## `email`

Present on every instance. `send`, `confirm`, and `lockoutStatus` throw `FEATURE_DISABLED` until `email-verification` is enabled. `requestChange` and `confirmChange` throw `FEATURE_DISABLED` until `email-change` is enabled. See [Email verification](../agents/email-verification.md) and [Email change](../agents/email-change.md).

### `email.confirm(token, context?)`

Returns an issued session. Success sets `emailVerifiedAt` and clears the token. A second use of that token is `INVALID_VERIFICATION_TOKEN`.

### `email.send(accessToken)`

Sends another verification message for the access token's user. Returns `{ message, retryAfterSeconds }`. Too soon is `RESEND_COOLDOWN`.

### `email.lockoutStatus(userId)`

Returns `{ lockout, hoursRemaining }` using the configured grace and `now`.

### `email.requestChange(accessToken, { email, currentPassword? }, context?)`

Stores one pending change and sends the token to the new address. The current address gets a notice with no token. A password account must send `currentPassword`. Returns `{ ok: true, retryAfterSeconds }`.

### `email.confirmChange({ token }, context?)`

Writes `authvora_users.email`, sets `emailVerifiedAt`, clears any verification token, deletes the pending row, and revokes every session. Returns `{ ok: true }`. It does not mint a session.

`isEmailVerificationLockout(user, { graceHours }, now?)` and `assertEmailVerificationUnlocked(user, { graceHours }, now?)` are pure helpers. The assert throws `EMAIL_NOT_VERIFIED_LOCKOUT`.

## `password`

Present on every instance. Calls throw `FEATURE_DISABLED` until `password-reset` is enabled. See [Password reset](../agents/password-reset.md).

### `password.requestReset(email, context?)`

Returns `{ message }`. The message does not depend on whether the account exists or whether an abuse key is locked. `context.ip` counts toward `password_reset` when `login-abuse-protection` is on. A locked key does not send mail.

### `password.reset({ token, password })`

Returns `{ ok: true }`. Replaces the password and revokes every session for that user.

## `loginMethods`

### `loginMethods.get()`

Returns `{ methods, secondFactors, totpPolicy, oauth }`. See [Login methods](../agents/login-methods.md).

## `oauth`

Present on every instance. Authorize, callback, and exchange throw `LOGIN_METHOD_DISABLED` until the provider is listed and configured. Unlink throws `FEATURE_DISABLED` until that provider's feature is on. See [OAuth](../agents/oauth.md).

### `oauth.status(provider)`

Returns `{ provider, enabled, configured }`. An unknown provider is `NOT_FOUND`.

### `oauth.authorize(provider, input?)`

`input` may set `redirectUri`, `returnUrl`, `acceptedTermsAndPrivacy`, and `linkAccessToken`. Returns `{ authorizationUrl }`.

### `oauth.callback(provider, input?)`

`input` may set `code`, `state`, `error`, `user` (Apple form JSON), and `redirectUri`. An echoed `redirectUri` must match the value stored with state. Returns `{ type: 'json', body }` or `{ type: 'redirect', location }`.

### `oauth.exchange(provider, code, context?)`

Consumes the one-time code and returns an issued session. `amr` is `oauth` and the provider id.

### `oauth.unlink(provider, accessToken, context?)`

Returns `{ ok: true }` when another factor remains. A remaining passkey or a usable email OTP login counts.

## `passkeys`

Present on every instance. Ceremonies throw `LOGIN_METHOD_DISABLED` until `passkey` is listed and the relying party is set, and `FEATURE_DISABLED` until `passkeys` is on. See [Passkeys](../agents/passkeys.md).

`registerBegin(accessToken?, input?)` returns creation options. `registerFinish(accessToken?, body, context?)` returns `{ passkey, session? }`. `authenticateBegin(accessToken?, input?)` returns request options. `authenticateFinish(accessToken?, body, context?)` returns a session, or `{ ok: true }` for step-up. `list(accessToken)` returns `{ passkeys }`. `remove(accessToken, id, context?)` returns `{ ok: true }` or `CANNOT_UNLINK_LAST_FACTOR`.

## `totp`

Present on every instance. See [TOTP](../agents/totp.md). `enrollBegin({ accessToken?, mfaToken? })` returns `{ secret, otpauthUri }`. `enrollConfirm({ accessToken?, mfaToken?, code }, context?)` returns `{ recoveryCodes, session? }`. `verify({ mfaToken, code?, recoveryCode? }, context?)` returns a session. `regenerate` and `disable` take an access token and exactly one of `password`, `code`, or `recoveryCode`.

## `emailOtp`

Present on every instance. See [Email OTP](../agents/email-otp.md). `request(email, context?)` returns `{ message }`. `verify({ email, code, acceptedTermsAndPrivacy? }, context?)` returns a session, or throws `MFA_REQUIRED` when TOTP still applies.

## `tenants`

Present on every instance. Calls throw `FEATURE_DISABLED` until `tenancy` is enabled. See [Tenancy](../agents/tenancy.md).

`list(accessToken)` returns `{ tenants }`. `create(accessToken, { name }, context?)` returns `{ tenant }`. `get` and `rename` return `{ tenant, role, isFounder, canInviteMembers }`. `members` returns `{ members, invites }`. `setRole` returns `{ member }`. `removeMember` returns `{ ok: true }`. `invite` and `resendInvite` return `{ invite, token }`. `revokeInvite` returns `{ ok: true }`. `acceptInvite(accessToken, token, context?)` and `transferFounder(accessToken, tenantId, { userId }, context?)` return tenant access.

`toPayvoraAuthenticate({ user, tenantId, role, isFounder })` returns `{ accountId, isOwner, isAdmin }`. `accountId` is `tenantId`. `isOwner` is true for an owner or the founder. `isAdmin` is `user.isAdmin`. A blank `tenantId` throws `INVALID_INPUT`.

## `apiKeys`

Present on every instance. Calls throw `FEATURE_DISABLED` until `tenant-api-keys` is enabled. That feature also requires `tenancy`. See [Tenant API keys](../agents/tenant-api-keys.md).

`rotate(accessToken, tenantId, context?)` returns the metadata plus `apiKey` once. `getMeta(accessToken, tenantId)` returns `{ hasKey, prefix, createdAt, rotatedAt }`. `verify(raw)` returns `{ tenantId, founderUserId }`.

## `admin`

Present on every instance. Calls throw `FEATURE_DISABLED` until `admin-users` is enabled. See [Admin users](../agents/admin-users.md).

`admin.users.search(accessToken, { q, cursor, limit })` returns `{ users, nextCursor }`. `admin.users.get(accessToken, userId)` returns one user. A caller who is not a platform admin receives `ADMIN_REQUIRED`.

## `mcp`

Present on every instance. Calls throw `FEATURE_DISABLED` until `mcp-oauth` is enabled. See [MCP OAuth](../agents/mcp.md).

`metadata(issuer)` returns the authorization-server discovery document, including `authvora_version`. `AUTHVORA_VERSION` is exported from `authvora/server` and `authvora/mcp`. `register(body)` creates a client. The body uses OAuth snake_case. `authorize({ issuer, accessToken, query })` and `continueAuthorization({ issuer, accessToken, sessionId })` return `{ location }`. `token(body, authorizationHeader?)` returns the token response. `revoke(body, authorizationHeader?)` returns `{}`. `verifyAccess(token)` returns `{ userId, clientId, scopes, expiresAt }` or `null`. A disabled, blacklisted, or deleted user throws `ACCOUNT_DISABLED`. That token is not a browser session. `sessions.verifyAccess` rejects it.

Passing `mcp` replaces `AUTHVORA_MCP_*`. `authvora/mcp` exports `AUTHVORA_VERSION`, `createPkce`, `pkceChallenge`, `authorizationServerMetadata`, `mcpAuthorizeUrl`, and `readAuthorizationRedirect`.

## `webhooks`

Present on every instance. Calls throw `FEATURE_DISABLED` until `webhooks` is enabled. See [Webhooks](../agents/webhooks.md).

`upsertEndpoint({ url, events, enabled })` creates an endpoint and returns `secret` once. `upsertEndpoint({ id, url, events, enabled })` updates and does not return `secret`. `listEndpoints()` returns `{ endpoints }` without secrets. `deleteEndpoint(id)` returns `{ ok: true }`. `deliverDue()` returns `{ delivered, failed, pending }`. `verifySignature(input)` is synchronous and matches `verifyWebhookSignature` from `authvora/server`. HTTP admin routes require `isAdmin`. These methods do not.

Passing `webhooks` replaces `AUTHVORA_WEBHOOK_ENCRYPTION_KEY` and `AUTHVORA_WEBHOOKS_ALLOW_LOOPBACK`. `autoDeliver` and `pollIntervalMs` are config only.

## `import`

Present on every instance. `import.users(input)`, `import.tenants(input)`, and `import.members(input)` upsert JSON records. `input` is an array, one object, or `{ users }`, `{ tenants }`, or `{ members }`. The result is `{ kind, read, created, updated }`.

Users preserve `id` and bcrypt or Argon2id `passwordHash` values. Import does not rehash. Emails are trimmed and lowercased. OAuth rows need `provider` and `subject`. Tenants and members throw `FEATURE_DISABLED` until `tenancy` is enabled. OAuth identities throw `FEATURE_DISABLED` until an oauth feature is enabled. A missing migration throws `MIGRATIONS_PENDING`. Sessions, plaintext passwords, and token fields throw `INVALID_INPUT` and write nothing for that call. The same file run twice reports `created: 0`. Import does not send mail or emit events. See [Import](../agents/import.md).

## `migrate()`, `migrationStatus()`, `doctor()`, `close()`

`migrate()` applies one baseline per enabled feature, including core, and returns the status plus `changed`. `migrationStatus()` reports each baseline and does not migrate. `doctor()` returns the full report, including redacted config. `jwks()` returns `{ keys }`. HS256 is an empty list. EdDSA lists public keys only. `close()` stops the webhook poller and closes the database. `features.selected` is the enabled feature ids. `features.list()` is the registry document, with no database.

`GET /v1/health` calls `doctor()` and returns `{ ok, checks }`. Each check is `{ id, ok, severity, code }`. The response omits config, secrets, table names, and check details. It is 200 when `ok` is true and 503 when an error check fails. It does not require a session.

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

`context` is `{ ip, userAgent, label }`. The HTTP handler fills `userAgent` and `label` from `User-Agent` and `X-Authvora-Session-Label`. It fills `ip` from the first `X-Forwarded-For` entry only when `trustProxy` is true.

## `createAuthvoraHandler({ authvora, basePath?, csrf?, secure?, trustProxy? })`

From `authvora/http`. Returns `(request: Request) => Promise<Response>`. See [REST API](rest-api.md) and [Host integration](../agents/host-integration.md).

`transport()` on the AuthVora instance returns the non-secret cookie and TTL settings the handler uses. `redactedConfig()` never includes the JWT secret, the TOTP pepper, the webhook encryption key, OAuth client secrets, or the Apple private key. It reports `hasTotpPepper`, `hasWebhookEncryptionKey`, `webhooksAutoDeliver`, `webhooksAllowLoopback`, `webhooksPollIntervalMs`, `webauthnRpId`, `webauthnOrigin`, `webauthnDerived`, `mcpScopes`, `mcpPublicBaseUrl`, `mcpLoginUrl`, and `mcpRedirectOrigins`. The MCP fields and the webhook flags are not secrets.
