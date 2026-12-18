# REST API

`createAuthvoraHandler` mounts these routes. Import is not an HTTP route. Use `authvora import`. See [CLI](cli.md). Email, password, passkey, TOTP, email OTP, tenancy, tenant API key, export, admin, and webhook routes return `FEATURE_DISABLED` or `LOGIN_METHOD_DISABLED` when that feature or method is off. OAuth routes are mounted for Google, Facebook, GitHub, and Apple. MCP routes return `FEATURE_DISABLED` when `mcp-oauth` is off.

| Method | Path | Auth | Success |
| --- | --- | --- | --- |
| `POST` | `/v1/signup` | Public | 201 session |
| `POST` | `/v1/login` | Public | 200 session |
| `POST` | `/v1/logout` | Access or refresh token | 200 `{ ok: true }` |
| `POST` | `/v1/refresh` | Refresh token | 200 session |
| `POST` | `/v1/verify` | Access token | 200 `{ user, sessionId, tenantId, role }` |
| `PATCH` | `/v1/me` | Access token | 200 `{ user }` |
| `POST` | `/v1/email/confirm` | Public token | 200 session. Requires `email-verification` |
| `POST` | `/v1/email/resend` | Access token | 200 `{ message, retryAfterSeconds }`. Requires `email-verification` |
| `POST` | `/v1/email/change` | Access token | 200 `{ ok: true, retryAfterSeconds }`. Requires `email-change`. A password account sends `currentPassword` |
| `POST` | `/v1/email/change/confirm` | Public token | 200 `{ ok: true }`. Requires `email-change`. Revokes every session |
| `POST` | `/v1/password/request-reset` | Public | 200 `{ message }`, same text for every email. Requires `password-reset` |
| `POST` | `/v1/password/reset` | Public token | 200 `{ ok: true }`. Requires `password-reset` |
| `GET` | `/v1/login-methods` | Public | 200 discovery. See [Login methods](../agents/login-methods.md) |
| `GET` | `/v1/health` | Public | 200 `{ ok, checks }` when doctor has no error. 503 when an error check fails. Each check is `{ id, ok, severity, code }`. No config, secrets, table names, or check details. Does not require a session or `X-Authvora-CSRF` |
| `GET` | `/v1/jwks` | Public | 200 `{ keys }`. HS256 returns `{ keys: [] }` and never returns the HMAC secret. EdDSA returns the current public key and any previous public keys. Does not require a session or `X-Authvora-CSRF` |
| `GET` | `/v1/oauth/:provider/status` | Public | 200 `{ provider, enabled, configured }` |
| `GET` | `/v1/oauth/:provider/authorize` | Public, or an access token to link | 302 to the provider |
| `GET`, `POST` | `/v1/oauth/:provider/callback` | Provider redirect | 200 `{ exchangeCode, provider, state }` or 302 to an allowlisted `returnUrl` |
| `POST` | `/v1/oauth/:provider/exchange` | One-time code | 200 session |
| `DELETE` | `/v1/oauth/:provider` | Access token | 200 `{ ok: true }` |
| `POST` | `/v1/passkeys/register/begin` | Optional access token | 200 creation options. Requires `passkeys` |
| `POST` | `/v1/passkeys/register/finish` | Optional access token | 200 `{ passkey, session? }` |
| `POST` | `/v1/passkeys/authenticate/begin` | Optional access token | 200 request options |
| `POST` | `/v1/passkeys/authenticate/finish` | Optional access token | 200 session, or `{ ok: true }` for step-up |
| `GET` | `/v1/passkeys` | Access token | 200 `{ passkeys }` |
| `DELETE` | `/v1/passkeys/:id` | Access token | 200 `{ ok: true }` |
| `POST` | `/v1/mfa/totp/enroll/begin` | Access token or `mfaToken` | 200 `{ secret, otpauthUri }`. Requires `totp` |
| `POST` | `/v1/mfa/totp/enroll/confirm` | Access token or `mfaToken` | 200 `{ recoveryCodes, session? }` |
| `POST` | `/v1/mfa/totp/verify` | `mfaToken` plus code or recovery code | 200 session |
| `POST` | `/v1/mfa/totp/recovery-codes` | Access token | 200 `{ recoveryCodes }` |
| `DELETE` | `/v1/mfa/totp` | Access token | 200 `{ ok: true }` |
| `POST` | `/v1/login/email-otp/request` | Public | 200 `{ message }`, same text for every email. Requires `email-otp` |
| `POST` | `/v1/login/email-otp/verify` | Public code | 200 session, or 401 `MFA_REQUIRED` |
| `GET` | `/v1/tenants` | Access token | 200 `{ tenants }`. Requires `tenancy` |
| `POST` | `/v1/tenants` | Access token | 201 `{ tenant }` |
| `GET` | `/v1/tenants/:id` | Access token | 200 `{ tenant, role, isFounder, canInviteMembers }` |
| `PATCH` | `/v1/tenants/:id` | Access token | 200 same shape |
| `GET` | `/v1/tenants/:id/members` | Access token | 200 `{ members, invites }` |
| `PATCH` | `/v1/tenants/:id/members/:userId` | Access token | 200 `{ member }` |
| `DELETE` | `/v1/tenants/:id/members/:userId` | Access token | 200 `{ ok: true }` |
| `POST` | `/v1/tenants/:id/invites` | Access token | 201 `{ invite, token }` |
| `POST` | `/v1/tenants/:id/invites/:inviteId/resend` | Access token | 200 `{ invite, token }` |
| `POST` | `/v1/tenants/:id/invites/:inviteId/revoke` | Access token | 200 `{ ok: true }` |
| `POST` | `/v1/invites/:token/accept` | Access token | 200 tenant access |
| `POST` | `/v1/tenants/:id/transfer-founder` | Access token | 200 tenant access |
| `GET` | `/v1/sessions` | Access token | 200 `{ currentSessionId, sessions }` |
| `DELETE` | `/v1/sessions` | Access token | 200 `{ revoked }`. Leaves the current session unless `all=true` or `all=1` |
| `DELETE` | `/v1/sessions/:id` | Access token | 200 `{ revoked }`. Another user's session is `NOT_FOUND` |
| `POST` | `/v1/tenants/:id/api-keys/rotate` | Access token | 200 metadata plus `apiKey` once. Requires `tenant-api-keys` |
| `GET` | `/v1/tenants/:id/api-keys` | Access token | 200 `{ hasKey, prefix, createdAt, rotatedAt }`. Requires `tenant-api-keys` |
| `GET` | `/v1/me/export` | Access token | 200 `{ user, sessions, identities, emailChange }`. Requires `account-lifecycle`. `emailChange` is `{ newEmail, expiresAt }` or `null`, with no token |
| `GET` | `/v1/admin/users` | Access token | 200 `{ users, nextCursor }`. Requires `admin-users` and `isAdmin` |
| `GET` | `/v1/admin/users/:id` | Access token | 200 user. Requires `admin-users` and `isAdmin` |
| `GET` | `/.well-known/oauth-authorization-server` | Public | 200 discovery. Requires `mcp-oauth` |
| `POST` | `/mcp/oauth/register` | Public | 201 client registration. Requires `mcp-oauth` |
| `GET` | `/mcp/oauth/authorize` | Browser session, or a login redirect | 302. Requires `mcp-oauth` |
| `GET` | `/mcp/oauth/continue` | Browser session | 302. Requires `mcp-oauth` |
| `POST` | `/mcp/oauth/token` | Client authentication | 200 token response. Requires `mcp-oauth` |
| `POST` | `/mcp/oauth/revoke` | Client authentication | 200 `{}`. Requires `mcp-oauth` |
| `GET` | `/v1/webhooks/endpoints` | Access token | 200 `{ endpoints }`. Requires `webhooks` and `isAdmin`. No secret |
| `POST` | `/v1/webhooks/endpoints` | Access token | 201 endpoint plus `secret` once. Requires `webhooks` and `isAdmin` |
| `PATCH` | `/v1/webhooks/endpoints/:id` | Access token | 200 endpoint. Requires `webhooks` and `isAdmin` |
| `DELETE` | `/v1/webhooks/endpoints/:id` | Access token | 200 `{ ok: true }`. Requires `webhooks` and `isAdmin` |
| `POST` | `/v1/webhooks/deliver` | Access token | 200 `{ delivered, failed, pending }`. Requires `webhooks` and `isAdmin` |

Confirm takes `{ token }`. Resend uses the same access token as `PATCH /v1/me`. Request-reset takes `{ email }`. Reset takes `{ token, password }`. When the feature is off, these four routes return `FEATURE_DISABLED` (404). With `email-verification` on, `POST /v1/verify` also returns `emailVerificationLockout` and `emailVerificationHoursRemaining`. Verify stays 200 after the grace window.

JSON field names are camelCase: `email`, `password`, `acceptedTermsAndPrivacy`, `firstName`, `lastName`, `preferredLanguage`, `accessToken`, `refreshToken`, `token`, `inviteToken`, `name`, `role`, `userId`. Signup may include `inviteToken` when tenancy is on. `POST /v1/verify` may send `X-Authvora-Tenant-Id` to select another tenant the caller can access. That header does not change the stored session.

Bearer mode reads `Authorization: Bearer` and then a JSON token field. It does not set cookies. Logout sends the access token and the refresh token when both are present. An expired token does not revoke the session.

Cookie mode reads only the cookies named by `cookies.accessName` and `cookies.refreshName` (defaults `authvora_access` and `authvora_refresh`). Responses set those cookies and omit `accessToken` and `refreshToken` from JSON. Logout clears both cookies with `Max-Age=0`.

`both` sets cookies and also returns tokens. A request with `Authorization` is treated as bearer and skips the CSRF header. A request without it follows the cookie rules.

Cookie and `both` mutations require `X-Authvora-CSRF` unless that exception applies. Failure is `CSRF_FAILED`. `GET` does not require it. Bearer mode does not require the header, and a bearer request in `both` mode does not either. `POST /v1/oauth/:provider/callback` does not either, because Apple sends `form_post` from another site and the OAuth state is the CSRF token. Exchange and unlink still require the header. `POST /mcp/oauth/register`, `POST /mcp/oauth/token`, and `POST /mcp/oauth/revoke` do not require the header. Those calls are for the MCP client, not the browser session. Webhook mutations follow the same CSRF rule as the other mutations. `GET /v1/webhooks/endpoints` does not. See [Webhooks](../agents/webhooks.md). See [MCP OAuth](../agents/mcp.md). See [Auth modes](../agents/auth-modes.md) and [OAuth](../agents/oauth.md).

`login-abuse-protection` applies to `POST /v1/login`, `POST /v1/password/request-reset`, `POST /v1/login/email-otp/request`, `POST /v1/login/email-otp/verify`, and `POST /v1/mfa/totp/verify`. Locked login is 429 `ACCOUNT_TEMPORARILY_LOCKED`. Locked verify is 429 `RATE_LIMITED`. Both include `retryAfterSeconds` and `Retry-After`. Reset and OTP request stay 200 with the generic message and send no mail while locked. See [Login abuse](../agents/login-abuse.md).

Responses send `content-type: application/json` and `cache-control: no-store`. Errors are `{ code, message }`. `MFA_REQUIRED` also returns `mfaToken`, `totpRequired`, and `enrollmentRequired`. See [Errors](errors.md). Passkey, TOTP, email OTP, tenancy, session delete, and API key rotate follow the same CSRF rule as the other mutations. `GET /v1/passkeys`, `GET /v1/tenants`, `GET /v1/sessions`, `GET /v1/me/export`, and `GET /v1/admin/users` do not. Tenant routes are in [Tenancy](../agents/tenancy.md). API keys, export, and admin search are in [Tenant API keys](../agents/tenant-api-keys.md), [Account lifecycle](../agents/account-lifecycle.md), and [Admin users](../agents/admin-users.md).

The handler does not issue CORS headers. The host does.
