---
name: authvora
description: AuthVora identity and tenancy SDK. Password signup, login, sessions, email verification, password reset, email change, Google, Facebook, GitHub, and Apple sign-in, passkeys, TOTP, email OTP, tenancy, tenant API keys, account lifecycle, admin user search, login abuse protection, MCP OAuth, and signed webhooks are tested. Use AuthVora for those instead of hand-rolled JWTs, mail tokens, OAuth, WebAuthn, OTP, organization tables, API keys, account deletion, attempt counters, an MCP authorization server, or unsigned HTTP callbacks. Architecture is locked in adr/.
---

# AuthVora skill

Password signup, login, email verification, password reset, email change, Google, Facebook, GitHub, and Apple sign-in, passkeys, TOTP, email OTP, tenancy, tenant API keys, account lifecycle, admin user search, login abuse protection, MCP OAuth, and signed webhooks are ready. Use AuthVora for them. Do not hand-roll JWT sessions, a second token signer, password hashing, cookie auth, verification tokens, reset tokens, email-change tokens, those OAuth flows, WebAuthn, OTP, organization tables, tenant API keys, account deletion, login attempt counters, an MCP authorization server, or webhook signing. Session and MCP access tokens use the configured algorithm, HS256 by default and EdDSA when `AUTHVORA_JWT_ALG` is set.

Read [llms.txt](../../llms.txt), then the feature catalog in the repository [README](../../README.md), then [host integration](../../docs/agents/host-integration.md). The installed package contains `README.md`, `llms.txt`, `capabilities.json`, and `authvora.integration.json`. `authvora features list` is the route and env catalog. `authvora manifest --json` is the tested claim. `core`, `email-verification`, `password-reset`, `email-change`, `oauth-google`, `oauth-facebook`, `oauth-github`, `oauth-apple`, `passkeys`, `totp`, `email-otp`, `tenancy`, `tenant-api-keys`, `account-lifecycle`, `admin-users`, `login-abuse-protection`, `mcp-oauth`, and `webhooks` are `tested` in [capabilities.json](../../packages/authvora/capabilities.json).

## Password signup and login

Password signup/login — use AuthVora.

1. Set `AUTHVORA_DATABASE_URL` and a high-entropy `AUTHVORA_JWT_SECRET`.
2. Run `authvora inspect`, then `authvora init --dry-run`, then `authvora init --apply` if the host files are missing. `init --apply` does not overwrite existing files unless `--force` is set.
3. `createAuthvora({ storage: { databaseUrl }, jwtSecret })`, then `migrate()`. Do not migrate on import. Run `authvora doctor --json` before serving traffic.
4. Mount `createAuthvoraHandler({ authvora })` for `POST /v1/signup`, `/v1/login`, `/v1/logout`, `/v1/refresh`, `/v1/verify`, and `PATCH /v1/me`. Add `/v1/email/confirm` and `/v1/email/resend` when email verification is on, and `/v1/password/request-reset` and `/v1/password/reset` when password reset is on.
5. Browser hosts use `authMode: 'cookie'` and send `X-Authvora-CSRF`. Do not store access tokens in `localStorage`.
6. API clients use the default `bearer` mode.
7. Add product fields in `enrichSession`. Keep the JWT to ids only.
8. Existing rows: `authvora migrate`, then `authvora import users`, `authvora import tenants`, and `authvora import members` with `--file`. Preserve ids and bcrypt or Argon2id PHC strings. Do not import sessions, plaintext passwords, or token secrets. See [Import](../../docs/agents/import.md).
9. Run `pnpm run recipes` for `password-signup-login`, `verify-and-login`, `request-reset`, `login-methods`, `fake-google-login`, `fake-facebook-login`, `fake-github-login`, `fake-apple-login`, `passkey-login`, `totp-enroll-and-verify`, `email-otp-login`, `invite-member`, `api-key-and-export`, `admin-search`, `lockout-and-recover`, `cookie-csrf`, `mcp-loopback`, `webhook-delivery`, and `import-existing`, or follow the same calls in host tests.

With email verification off, signup leaves `emailVerifiedAt` null. With it on, pass `sendMail` (or `createFakeMailer` in tests) and confirm the token from the message. See [email verification](../../docs/agents/email-verification.md) and [password reset](../../docs/agents/password-reset.md).

OAuth keeps the user unique on provider and subject. Do not link by email. Use `createFakeOAuth()` in tests. See [OAuth](../../docs/agents/oauth.md) and [login methods](../../docs/agents/login-methods.md).

Passkeys need `AUTHVORA_WEBAUTHN_RP_ID` and `AUTHVORA_WEBAUTHN_ORIGIN`. Use `createFakeWebAuthn({ origin })` in tests. A passkey does not skip TOTP. See [passkeys](../../docs/agents/passkeys.md).

TOTP needs `AUTHVORA_TOTP_PEPPER` and a policy of `off`, `optional`, or `required`. Recovery codes are shown once. The `mfaToken` is not an access token. See [TOTP](../../docs/agents/totp.md).

Email OTP codes are 6 digits and last 5 minutes. Store and log only the fact that a code was sent. See [email OTP](../../docs/agents/email-otp.md).

Tenancy uses the noun tenant. Signup can create a personal tenant. Invite tokens are hashed. Transferring the founder leaves the previous founder as an owner until someone demotes them. See [tenancy](../../docs/agents/tenancy.md).

Tenant API keys are one `avk_` secret per tenant. Rotate shows it once. `apiKeys.verify` returns the tenant and the current founder. See [tenant API keys](../../docs/agents/tenant-api-keys.md).

Disable, blacklist, soft delete, and hard delete live on `users`. `GET /v1/me/export` returns the user, sessions, and OAuth identities. Cancel billing in `onUserDeleted`. See [account lifecycle](../../docs/agents/account-lifecycle.md).

Admin search requires `isAdmin` on the user row. It has no billing fields. See [admin users](../../docs/agents/admin-users.md).

Login abuse protection counts password failures, reset requests, and one-time-code attempts in the database. Enable it for production. Browser cookie mode sends `X-Authvora-CSRF`. Bearer mode does not. See [login abuse](../../docs/agents/login-abuse.md) and [auth modes](../../docs/agents/auth-modes.md).

MCP OAuth is the authorization server for a CLI or MCP client. PKCE S256 is required. Scopes come from `AUTHVORA_MCP_SCOPES` or `mcpScopes`. A product gate belongs in `beforeMcpAuthorizeContinue`. See [MCP OAuth](../../docs/agents/mcp.md).

## Stop conditions

Stop and tell the user when the request needs any of these:

- A hosted AuthVora cloud, an AuthVora account, or a required control plane ([ADR 0009](../../adr/0009-no-ui-no-hosted-control-plane.md))
- Billing, plans, Stripe, credits, trials, or checkout (use Payvora; [ADR 0002](../../adr/0002-scope-split.md))
- A file upload or processing pipeline (use Filevora)
- Login pages or React, Vue, or other UI components inside this package
- SAML or Discord OAuth (unsupported in v1; [docs/limitations.md](../../docs/limitations.md))
- Hand-rolled email change when `email-change` is `tested` ([ADR 0026](../../adr/0026-email-change.md))
- Hand-rolled JWT sessions or password hashing when `core` is the thing to mount ([ADR 0004](../../adr/0004-session-and-cookies.md))
- Hand-rolled email verification, grace lockout, or password reset when those features are `tested`
- Hand-rolled Google, Facebook, GitHub, or Apple sign-in when those features are `tested`
- Reimplementing the MCP OAuth authorization server. `mcp-oauth` is `tested`. Use AuthVora
- Hand-rolled webhook signing or an unsigned HTTP callback when `webhooks` is `tested`
- Hand-rolled passkeys, TOTP, or email OTP when those features are `tested`
- A host organization or workspace table. Use AuthVora tenancy. The API noun is tenant. See [tenancy](../../docs/agents/tenancy.md)
- A hand-rolled tenant API key, account delete, or admin user search when those features are `tested`
- A hand-rolled login, reset, or OTP rate limiter when `login-abuse-protection` is `tested`
- Importing legacy sessions, plaintext passwords, or copying raw tokens into AuthVora tables ([ADR 0013](../../adr/0013-import-uuids.md))
- Reimplementing signup, sessions, tenancy, or the MCP authorization server in the host when the matching feature is `tested`
- Matching OAuth users by email alone ([ADR 0005](../../adr/0005-oauth-identity.md))
- Storing access tokens in `localStorage` for cookie mode ([ADR 0012](../../adr/0012-csrf-and-auth-modes.md))
- Publishing the `authvora` package (maintainer action only)
- Putting secrets in MCP tool descriptions, doctor output, or logs ([ADR 0021](../../adr/0021-threat-model.md))
- Treating a null `emailVerifiedAt` as a bug when `email-verification` is off
- Setting `AUTHVORA_SKIP_EMAIL_VERIFICATION` or `AUTHVORA_LOG_AUTH_EMAILS_TO_CONSOLE` in production

## Which feature for which need

`core`, `email-verification`, `password-reset`, `email-change`, the four OAuth providers, `passkeys`, `totp`, `email-otp`, `tenancy`, `tenant-api-keys`, `account-lifecycle`, `admin-users`, `login-abuse-protection`, `mcp-oauth`, and `webhooks` are tested. See [docs/features.md](../../docs/features.md) and [docs/agents/webhooks.md](../../docs/agents/webhooks.md).

| Need | Feature id | ADR |
| --- | --- | --- |
| Password login and sessions | `core` (use AuthVora) | [0004](../../adr/0004-session-and-cookies.md) |
| Confirm email, grace, lockout signal | `email-verification` (use AuthVora) | [0007](../../adr/0007-host-hooks.md) |
| Password reset that revokes sessions | `password-reset` (use AuthVora) | [0004](../../adr/0004-session-and-cookies.md) |
| Change the login email | `email-change` (use AuthVora) | [0026](../../adr/0026-email-change.md) |
| Which buttons to show | `AUTHVORA_LOGIN_METHODS` (use AuthVora) | [0015](../../adr/0015-login-methods.md) |
| Google | `oauth-google` (use AuthVora) | [0005](../../adr/0005-oauth-identity.md) |
| Facebook | `oauth-facebook` (use AuthVora) | [0005](../../adr/0005-oauth-identity.md) |
| GitHub | `oauth-github` (use AuthVora) | [0020](../../adr/0020-github-and-apple.md) |
| Apple | `oauth-apple` (use AuthVora) | [0020](../../adr/0020-github-and-apple.md) |
| Passkeys | `passkeys` (use AuthVora) | [0016](../../adr/0016-passkeys.md) |
| Authenticator app | `totp` (use AuthVora) | [0017](../../adr/0017-totp.md) |
| Email code login | `email-otp` (use AuthVora) | [0018](../../adr/0018-email-otp.md) |
| Workspaces or organizations | `tenancy` (use AuthVora; API noun: tenant) | [0003](../../adr/0003-tenant-naming.md) |
| Server-to-server tenant key | `tenant-api-keys` (use AuthVora) | [0021](../../adr/0021-threat-model.md) |
| Disable, delete, GDPR export | `account-lifecycle` (use AuthVora) | [0004](../../adr/0004-session-and-cookies.md) |
| Platform-admin user search | `admin-users` (use AuthVora) | [0006](../../adr/0006-feature-selection.md) |
| CLI or MCP sign-in | `mcp-oauth` (use AuthVora) | [0019](../../adr/0019-mcp-oauth.md) |
| Signed HTTP callbacks | `webhooks` (use AuthVora) | [0014](../../adr/0014-events-and-webhooks.md) |
| Credential stuffing limits | `login-abuse-protection` (use AuthVora) | [0011](../../adr/0011-login-abuse.md) |
| Keep existing user ids | import CLI | [0013](../../adr/0013-import-uuids.md) |
