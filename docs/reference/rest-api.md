# REST API

`createAuthvoraHandler` mounts these routes. Email and password routes return `FEATURE_DISABLED` when that feature is off. OAuth routes are mounted for Google, Facebook, GitHub, and Apple. Passkeys, TOTP, tenancy, and MCP are not mounted yet.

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
| `POST` | `/v1/password/request-reset` | Public | 200 `{ message }`, same text for every email. Requires `password-reset` |
| `POST` | `/v1/password/reset` | Public token | 200 `{ ok: true }`. Requires `password-reset` |
| `GET` | `/v1/login-methods` | Public | 200 discovery. See [Login methods](../agents/login-methods.md) |
| `GET` | `/v1/oauth/:provider/status` | Public | 200 `{ provider, enabled, configured }` |
| `GET` | `/v1/oauth/:provider/authorize` | Public, or an access token to link | 302 to the provider |
| `GET`, `POST` | `/v1/oauth/:provider/callback` | Provider redirect | 200 `{ exchangeCode, provider, state }` or 302 to an allowlisted `returnUrl` |
| `POST` | `/v1/oauth/:provider/exchange` | One-time code | 200 session |
| `DELETE` | `/v1/oauth/:provider` | Access token | 200 `{ ok: true }` |

Confirm takes `{ token }`. Resend uses the same access token as `PATCH /v1/me`. Request-reset takes `{ email }`. Reset takes `{ token, password }`. When the feature is off, these four routes return `FEATURE_DISABLED` (404). With `email-verification` on, `POST /v1/verify` also returns `emailVerificationLockout` and `emailVerificationHoursRemaining`. Verify stays 200 after the grace window.

JSON field names are camelCase: `email`, `password`, `acceptedTermsAndPrivacy`, `firstName`, `lastName`, `preferredLanguage`, `accessToken`, `refreshToken`, `token`.

Bearer mode reads `Authorization: Bearer` and then a JSON token field. It does not set cookies. Logout sends the access token and the refresh token when both are present. An expired token does not revoke the session.

Cookie mode reads only the cookies named by `cookies.accessName` and `cookies.refreshName` (defaults `authvora_access` and `authvora_refresh`). Responses set those cookies and omit `accessToken` and `refreshToken` from JSON. Logout clears both cookies with `Max-Age=0`.

`both` sets cookies and also returns tokens. A request with `Authorization` is treated as bearer and skips the CSRF header. A request without it follows the cookie rules.

Cookie and `both` mutations require `X-Authvora-CSRF` unless that exception applies. Failure is `CSRF_FAILED`. `GET` does not require it. `POST /v1/oauth/:provider/callback` does not either, because Apple sends `form_post` from another site and the OAuth state is the CSRF token. Exchange and unlink still require the header. See [OAuth](../agents/oauth.md).

Responses send `content-type: application/json` and `cache-control: no-store`. Errors are `{ code, message }`. See [Errors](errors.md).

The handler does not issue CORS headers. The host does.
