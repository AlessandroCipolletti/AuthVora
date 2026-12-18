# AuthVora

AuthVora is a self-hosted TypeScript SDK for identity and tenancy. Users, sessions, and tenants live in the host database. There is no AuthVora account and no hosted control plane.

Your application keeps the product, the UI, and the mail transport. AuthVora keeps passwords, sessions, login methods, tenants, and the signed callbacks those features emit.

`core` password signup and sessions are always on. Email verification, password reset, email change, Google, Facebook, GitHub, and Apple sign-in, passkeys, TOTP, email OTP, tenancy, tenant API keys, account lifecycle, admin user search, login abuse protection, MCP OAuth, and signed webhooks are `tested`. Status lives in [packages/authvora/capabilities.json](packages/authvora/capabilities.json). This README is the implementation catalog. The capability file is the claim.

The npm package ships this README, `llms.txt`, `capabilities.json`, and `authvora.integration.json` next to `package.json`. Inside an install, those four names are siblings. `authvora features list` prints tables, routes, events, config keys, and env keys from the registry. `authvora manifest --json` prints which features are `tested`.

## Install

Node `>=22.13`. The package name is `authvora`. Source, issues, and pull requests: https://github.com/AlessandroCipolletti/AuthVora

```bash
pnpm add authvora
```

`npm install authvora` installs the same package. The CLI is `authvora` after install. `authvora --help` lists the commands.

Optional database drivers: `better-sqlite3`, `pg`, and `mysql2`. SQLite falls back to `node:sqlite` when `better-sqlite3` cannot be loaded. `@node-rs/argon2` is required only when new hashes use Argon2id or a stored hash is Argon2id.

### Local ports

CI and `pnpm test` use in-memory SQLite only. For optional Postgres or MySQL on your machine, `docker compose -f docker-compose.test.yml up -d` binds **`54421`** (Postgres) and **`13421`** (MySQL). Full workspace map: [`LOCAL_DEV_PORTS.md`](../LOCAL_DEV_PORTS.md).

## Contents

- [Fit / not a fit](#fit--not-a-fit)
- [Compatibility](#compatibility)
- [Quick start](#quick-start)
- [How a feature turns on](#how-a-feature-turns-on)
- [Features](#features)
- [Library methods](#library-methods)
- [HTTP API](#http-api)
- [SDK](#sdk)
- [CLI](#cli)
- [Install with an agent](#install-with-an-agent)
- [For coding agents](#for-coding-agents)
- [Develop this repository](#develop-this-repository)

## Fit / not a fit

**Install AuthVora when** a Node app needs password signup and sessions, email verification, password reset, Google, Facebook, GitHub, or Apple sign-in, passkeys, TOTP, email OTP, tenants and invites, a tenant API key, account disable or GDPR export, platform-admin user search, database login limits, an MCP OAuth authorization server, or signed webhooks, and those rows should live in the host database.

**Do not install AuthVora when** the host needs a hosted identity cloud, login-page components, billing, a file pipeline, SAML, or Discord OAuth. Plans and Stripe belong to Payvora. Uploads belong to Filevora. Screens belong to the host.

[packages/authvora/capabilities.json](packages/authvora/capabilities.json) is the source of truth for what is `tested`. Decision guide: [docs/agents/decision-guide.md](docs/agents/decision-guide.md). Limits: [docs/limitations.md](docs/limitations.md).

## Compatibility

| Requirement | Support |
| --- | --- |
| Node | `>=22.13`, ESM (`"type": "module"`). Node 22.13+ can also `require()` the same subpaths |
| Metadata DB | `AUTHVORA_DATABASE_URL`: `postgres://` / `postgresql://` (optional `pg`), `mysql://` / `mariadb://` (optional `mysql2`), or `sqlite:` / `sqlite::memory:` (`better-sqlite3`, else `node:sqlite`) |
| Redis | Not used. OAuth state, one-time codes, abuse counters, and the webhook outbox are database rows |
| Mail | Host `sendMail`. AuthVora does not open an SMTP connection |
| UI | None. The host renders login screens and reads `GET /v1/login-methods` |
| Serverless | The handler is a Web `Request` function. There is no required worker. Webhook delivery is `authvora webhooks deliver` or `webhooks.autoDeliver` |
| Payvora / Filevora | Separate packages, no shared dependency, separate table prefixes (`authvora_`, `payvora_`, `filevora_`) |

Full matrix: [docs/compatibility.md](docs/compatibility.md). Mount notes: [docs/agents/host-integration.md](docs/agents/host-integration.md).

## Quick start

### Try password signup (in memory)

`authvora/testing` opens `sqlite::memory:`, migrates, and accepts a short JWT secret. Use it for evaluation and tests. Do not ship `mode: 'test'` or `createTestContext()` in production.

```ts
import { createTestContext } from 'authvora/testing'

const { authvora } = createTestContext()
try {
  const session = await authvora.users.signup({
    email: 'ada@example.com',
    password: 'Correct-horse-1',
    acceptedTermsAndPrivacy: true,
  })
  const verified = await authvora.sessions.verifyAccess(session.accessToken)
  console.log({ userId: verified.user.id, sessionId: verified.sessionId })
} finally {
  await authvora.close()
}
```

`createTestContext()` enables `core` only and lists `password`. `emailVerifiedAt` stays null because email verification is off. The password needs 8 characters, one lowercase letter, and one uppercase letter or digit, and must fit in 72 bytes under the default bcrypt hash. Argon2id allows 256 bytes.

### Production mount

**1. Create the server.** `createAuthvora` opens the database and does not migrate. Call `migrate()` before the first signup.

```ts
import { createAuthvora } from 'authvora/server'
import { createAuthvoraHandler } from 'authvora/http'

const authvora = createAuthvora({
  storage: { databaseUrl: process.env.AUTHVORA_DATABASE_URL },
  jwtSecret: process.env.AUTHVORA_JWT_SECRET,
  authMode: 'bearer',
  features: ['email-verification', 'password-reset', 'login-abuse-protection'],
  autoMigrate: false,
  hooks: {
    async sendMail(message) {
      // Send message.to with the host mailer.
      // message.type is email_verification, email_verified, password_reset, email_otp, or tenant_invite.
      // message.data.token is the raw link or code. Do not log it.
    },
  },
})
await authvora.migrate()

export const authHandler = createAuthvoraHandler({ authvora })
```

`authHandler` is `(request: Request) => Promise<Response>`. `basePath` prefixes `/v1/...` (for example `/auth`). Browser hosts set `authMode: 'cookie'` and send `X-Authvora-CSRF` (any non-empty value, conventionally `1`) on mutating `/v1` routes. API clients stay on `bearer`. Passing `features` replaces `AUTHVORA_FEATURES` for that process. `core` stays on.

**2. Check the process before traffic.**

```bash
authvora doctor --json
```

Doctor redacts secrets. `GET /v1/health` returns `{ ok, checks }` and omits config. Replace the sample JWT secret from `authvora init`. Production doctor fails on a missing or weak secret.

Runnable mounts: [examples/node-sqlite](examples/node-sqlite/README.md), [examples/express-minimal](examples/express-minimal/README.md), [examples/nestjs-minimal](examples/nestjs-minimal/README.md), [examples/next-app-router](examples/next-app-router/README.md). `pnpm run recipes` runs the same calls the agent docs describe.

## How a feature turns on

`core` is always on. Every other id is off until it is listed.

| Knob | What it selects |
| --- | --- |
| `features` or `AUTHVORA_FEATURES` | Optional features. Comma-separated ids. `core` is implied and is not an enable id |
| `loginMethods` or `AUTHVORA_LOGIN_METHODS` | Buttons the host may offer. Default `password`. A listed method whose feature is off throws at startup |
| `secondFactors` | TOTP is the only second factor. List `totp` when that feature is on |
| `authvora features enable <id> --apply` | Migrates that id and its `requires` dependencies, then prints the `AUTHVORA_FEATURES` line |
| `authvora features disable <id> --apply` | Rejected. Disable does not drop tables. Remove the id from `AUTHVORA_FEATURES` when the plan says `blocked` is false |

`authvora features list` prints the registry with no database. `authvora manifest --json` prints [capabilities.json](packages/authvora/capabilities.json). Unknown ids, including `oauth-discord` and `saml-sso`, fail startup. `email-change` is a tested feature.

Config on `createAuthvora` wins over the environment. `oauth: {}`, `webauthn: {}`, `mcp: {}`, and `webhooks: {}` replace those environment variables, including with an empty object.

## Features

Each feature below is `tested`: an allowlisted test, an agent page, and a recipe exist. Deeper contracts stay on the linked page. [docs/features.md](docs/features.md) is the id index.

### `core` — passwords and sessions

Always on. `authvora migrate` creates the core tables. Password signup and login issue an access token (default 1 hour) and a rotating refresh token (default 7 days). The JWT carries `sub`, `sid`, `use`, `iat`, `exp`, `jti`, optional `amr`, and optional `tid`. Email, role, and profile stay in the database. Verify loads the user, so a disabled account fails before the token expires.

The default signing algorithm is HS256 with `AUTHVORA_JWT_SECRET`. `jwtAlg: 'EdDSA'` or `AUTHVORA_JWT_ALG` signs with the PKCS8 Ed25519 key in `AUTHVORA_JWT_PRIVATE_KEY`. Do not set both. Changing the algorithm rejects tokens from the other one. `GET /v1/jwks` returns the current public key and any previous public keys. A previous PEM that used an explicit id starts with `kid:<id>:`. HS256 returns `{ keys: [] }` and never returns the HMAC secret. Claims stay ids-only either way. `auth.jwks()` returns the same document.

`requireAcceptedTerms` defaults to true, so signup sends `acceptedTermsAndPrivacy: true`. Unknown email and wrong password both return `INVALID_CREDENTIALS`. A correct password on a disabled, deleted, or blacklisted user returns `ACCOUNT_DISABLED`. Refresh rotates the refresh token. Presenting a rotated refresh token revokes that session. `users.changePassword` checks the current password, keeps a history (default 5), and revokes every session.

New hashes are bcrypt. `passwordHash: 'argon2id'` or `AUTHVORA_PASSWORD_HASH` selects Argon2id for new hashes and needs the optional `@node-rs/argon2` package. Outside test mode the floor is 19 MiB of memory and time 2. Verification follows the stored prefix, including after the setting changes. A bcrypt check still stops at 72 bytes. Argon2id stops at 256. A successful login upgrades a hash that is not the selected algorithm, or an Argon2id hash below the configured memory or time, when the password fits that algorithm. A longer Argon2id password still logs in after the setting returns to bcrypt, and the stored hash stays Argon2id. This is not a feature id.

`GET /v1/sessions` lists the caller's sessions. `DELETE /v1/sessions/:id` revokes one owned session. `DELETE /v1/sessions` revokes the others. `?all=true` includes the current session.

Browser cookie names default to `authvora_access` and `authvora_refresh` (HttpOnly, `SameSite=Lax`). Cookie mode omits `accessToken` and `refreshToken` from JSON. Do not copy them into `localStorage`.

[Host integration](docs/agents/host-integration.md) · [ADR 0004](adr/0004-session-and-cookies.md) · [ADR 0024](adr/0024-password-hash-algorithms.md) · [ADR 0025](adr/0025-jwt-signing-keys.md) · recipe `password-signup-login`

### `email-verification`

Enable with `features: ['email-verification']`. Signup still returns a session. `emailVerifiedAt` stays null until confirm. `sendMail` runs in the signup transaction. A throw rolls the user back. The host builds the link from `data.token`. AuthVora stores the SHA-256 hash. The link is single use.

Grace defaults to 24 hours from `createdAt`. After that, `sessions.verifyAccess` still returns 200 and sets `emailVerificationLockout`. The host enforces the lock with `assertEmailVerificationUnlocked`, which throws `EMAIL_NOT_VERIFIED_LOCKOUT`. Login is not blocked. Leave confirm, resend, login, logout, refresh, verify, and password reset reachable while the rest of the product is locked.

`AUTHVORA_SKIP_EMAIL_VERIFICATION` and `AUTHVORA_LOG_AUTH_EMAILS_TO_CONSOLE` are rejected in production. Signing up again with the same unverified email and the same password rotates the token and returns the same user. A different password is `EMAIL_IN_USE`.

Routes: `POST /v1/email/confirm` `{ token }`, `POST /v1/email/resend`.

[Email verification](docs/agents/email-verification.md) · recipe `verify-and-login`

### `password-reset`

Enable with `features: ['password-reset']`. `POST /v1/password/request-reset` always returns the same message, whether or not the account exists. Mail goes out only for a real password user who is not deleted or blacklisted. A disabled user who still has a password can reset. Confirm replaces the bcrypt hash, revokes every session, and consumes the token. A bad token is `INVALID_RESET_TOKEN` before the password policy runs. Default TTL is 1 hour.

`sendMail` is required unless the development console flag is on. Skipping email verification does not remove that requirement.

Routes: `POST /v1/password/request-reset` `{ email }`, `POST /v1/password/reset` `{ token, password }`.

[Password reset](docs/agents/password-reset.md) · recipe `request-reset`

### `email-change`

Enable with `features: ['email-change']`. The current address stays the login identifier until `POST /v1/email/change/confirm`. A password account must send `currentPassword`. Passkey-only and OAuth-only accounts may start from a live session. The token goes only to the new address. The current address gets a notice with no token and no link. Confirm sets `emailVerifiedAt`, clears any verification token, and revokes every session. `PATCH /v1/me` never writes `email`. OAuth provider and subject stay the same.

Routes: `POST /v1/email/change` `{ email, currentPassword? }`, `POST /v1/email/change/confirm` `{ token }`.

[Email change](docs/agents/email-change.md) · [ADR 0026](adr/0026-email-change.md) · recipe `email-change`

### Login methods

`AUTHVORA_LOGIN_METHODS` is the second gate, not a feature id. Default is `password`. `GET /v1/login-methods` is public and is what the UI reads. A method appears in `methods` only when it is listed, its feature is on, and its credentials or relying party are configured. `enabled` means listed and the feature is on. `configured` means the provider secrets are present.

Method ids: `password`, `google`, `facebook`, `github`, `apple`, `passkey`, `email_otp`. `totp` is a second factor, not a method. Calling a method that is not listed returns `LOGIN_METHOD_DISABLED`. OAuth unlink needs the feature, not the current button list, so removing a button does not trap the account.

[Login methods](docs/agents/login-methods.md) · [ADR 0015](adr/0015-login-methods.md) · recipe `login-methods`

### `oauth-google`, `oauth-facebook`, `oauth-github`, `oauth-apple`

Enable the provider feature and list its method (`google`, `facebook`, `github`, `apple`). An identity is unique on `(provider, subject)`. AuthVora does not link a user from the email alone. A new subject whose email is already taken is `OAUTH_EMAIL_IN_USE`.

Every provider uses PKCE S256. State lasts about 10 minutes. The exchange code lasts about 60 seconds. Both are single use and stored as SHA-256 hashes. There is no Redis. Apple uses `response_mode=form_post`, so the callback accepts `POST`. The email comes from the identity token. The form `user` JSON supplies the name and is ignored as an email source. GitHub requests `read:user` and `user:email`. A missing or unverified GitHub email is `OAUTH_EMAIL_REQUIRED` on every GitHub login. `requireVerifiedEmail` defaults to true.

`redirect_uri` and `returnUrl` must match the allowlist exactly. A mismatch is `OAUTH_REDIRECT_MISMATCH` or `OPEN_REDIRECT` and is not sent as `Location`. `POST /v1/oauth/:provider/callback` does not require `X-Authvora-CSRF`, because Apple posts from another site and the state value is the CSRF token. Exchange and unlink still require the header in cookie mode.

Flow: `GET /v1/oauth/:provider/authorize` → provider → `GET` or `POST /v1/oauth/:provider/callback` → `POST /v1/oauth/:provider/exchange` `{ code }` → session. `amr` is `oauth` and the provider id. `DELETE /v1/oauth/:provider` unlinks when another factor remains (`CANNOT_UNLINK_LAST_FACTOR` otherwise).

Tests use `createFakeOAuth()` and `oauth: { transport }`. Production rejects that transport.

[OAuth](docs/agents/oauth.md) · recipes `fake-google-login`, `fake-facebook-login`, `fake-github-login`, `fake-apple-login`

### `passkeys`

Enable `passkeys` and list `passkey`. Set `AUTHVORA_WEBAUTHN_RP_ID` and `AUTHVORA_WEBAUTHN_ORIGIN`. Production startup fails when they disagree. A passkey is a primary factor. It does not skip TOTP. When TOTP still applies, passkey login returns `MFA_REQUIRED`.

Challenges last 5 minutes, are single use, and are hashed. Attestation is `none`. The user-present flag is required. ES256 P-256 is the only algorithm. The origin must match exactly. Registration without a session creates a user and still honors invite-only signup and the terms gate. Registration with an access token links the passkey and does not mint a session. Authentication with an access token is step-up and returns `{ ok: true }`.

Routes: `POST /v1/passkeys/register/begin`, `POST /v1/passkeys/register/finish`, `POST /v1/passkeys/authenticate/begin`, `POST /v1/passkeys/authenticate/finish`, `GET /v1/passkeys`, `DELETE /v1/passkeys/:id`.

Tests use `createFakeWebAuthn({ origin })`.

[Passkeys](docs/agents/passkeys.md) · recipe `passkey-login`

### `totp`

Enable `totp` and list `totp` in `secondFactors`. It is not a login method. Policy is `off`, `optional`, or `required`. When the feature is on and the policy is unset, the policy is `optional`. `optional` challenges users who have an active secret. `required` challenges every interactive login. A user with no secret gets `MFA_REQUIRED` and an enroll continuation.

`mfaToken` is not an access token. `POST /v1/verify` with that token returns 401. The continuation lasts 5 minutes. Enroll returns a base32 secret and an `otpauth://` URI once. The database stores AES-256-GCM ciphertext keyed by SHA-256 of `AUTHVORA_TOTP_PEPPER`, which is not the JWT secret. Confirm returns 8 recovery codes once (`XXXX-XXXX`). Each code works once. The code window is one 30-second step on either side. Disable and regenerate take exactly one of the current password, a current code, or an unused recovery code. Disable revokes every session.

Password signup, password login, email confirm, OAuth exchange, passkey login, and email OTP login pass through this gate. Refresh and `sessions.create` do not.

Routes: `POST /v1/mfa/totp/enroll/begin`, `POST /v1/mfa/totp/enroll/confirm`, `POST /v1/mfa/totp/verify`, `POST /v1/mfa/totp/recovery-codes`, `DELETE /v1/mfa/totp`.

Tests use `totpCode(base32Secret, now, windowStep)` from `authvora/testing`.

[TOTP](docs/agents/totp.md) · recipe `totp-enroll-and-verify`

### `email-otp`

Enable `email-otp` and list `email_otp`. This is a sign-in code. It is not email verification and not an email change. The code is 6 digits and lasts 5 minutes. Neither value is configurable. Only the SHA-256 hash is stored.

`POST /v1/login/email-otp/request` always returns the same message. Mail is sent for an existing user. `AUTHVORA_EMAIL_OTP_ALLOW_SIGNUP` (default false) also creates a user and sets `emailVerifiedAt`. Invite-only signup does not mail a code for an unknown address. The fifth wrong verify consumes the code. A match can still return `MFA_REQUIRED` when TOTP applies.

Routes: `POST /v1/login/email-otp/request` `{ email }`, `POST /v1/login/email-otp/verify` `{ email, code }`.

[Email OTP](docs/agents/email-otp.md) · recipe `email-otp-login`

### `tenancy`

Enable `tenancy`. The API noun is tenant. A host screen may say workspace or organization. Do not add a second organization table and do not rename the HTTP paths.

`createPersonalTenantOnSignup` defaults to true (config only, no env key). Password signup, the first OAuth login, passkey registration that creates a user, and email OTP signup each create one personal tenant. The user is founder and owner. The JWT may include `tid`. It does not include the role. Session JSON includes `tenantId` and `role` (`owner` or `member`). The founder is `owner` even when the membership row says `member`.

`POST /v1/verify` may send `X-Authvora-Tenant-Id` to read another tenant the caller can access. The header does not rewrite the stored session. Invite tokens are 32 bytes, returned once, stored as SHA-256, and last 48 hours. Invites start as `member`. `signupMode: 'inviteOnly'` with tenancy on requires `inviteToken` on password signup. OAuth, email OTP, and passkey signup stay invite-only and do not take that token.

`canInviteMembers` runs before an invite is stored (`action: 'invite'`) and again on accept (`action: 'accept'`). Only `true` allows it. `false` on accept revokes the invite. `transferFounder` moves `founderUserId`. The previous founder stays an owner until someone demotes them. AuthVora does not call Payvora. Map billing with `toPayvoraAuthenticate({ user, tenantId, role, isFounder })`, which returns `{ accountId, isOwner, isAdmin }` and sets `accountId` to `tenantId`.

Routes: `GET` and `POST /v1/tenants`, `GET` and `PATCH /v1/tenants/:id`, members, invites, `POST /v1/invites/:token/accept`, `POST /v1/tenants/:id/transfer-founder`.

[Tenancy](docs/agents/tenancy.md) · recipe `invite-member`

### `tenant-api-keys`

Enable `tenancy` and `tenant-api-keys`. One key per tenant. Rotate replaces it. The plaintext starts with `avk_`, is returned once, and is stored as a 12-character prefix plus a SHA-256 hash. Only an owner (the founder counts) can rotate or read metadata. `apiKeys.verify(raw)` returns `{ tenantId, founderUserId }` for the current founder. A previous key is `INVALID_API_KEY`.

Routes: `POST /v1/tenants/:id/api-keys/rotate`, `GET /v1/tenants/:id/api-keys`.

[Tenant API keys](docs/agents/tenant-api-keys.md) · recipe `api-key-and-export`

### `account-lifecycle`

Enable `account-lifecycle`. There is no new table. Disable, blacklist, soft delete, and hard delete are host-process methods on `users`. HTTP exposes `GET /v1/me/export`, which returns `{ user, sessions, identities, emailChange }` and omits password hashes, token hashes, API key secrets, and TOTP secrets. `emailChange` is the pending address, or `null`.

A disabled, blacklisted, or soft-deleted user cannot sign in. Soft delete keeps the email, so a new signup with that address is `EMAIL_IN_USE`. Hard delete removes that user's AuthVora rows. If they founded a tenant that still has another member, hard delete throws `INVALID_INPUT` and changes nothing. Transfer the founder first. Cancel billing in `onUserDeleted`. AuthVora does not call Payvora.

[Account lifecycle](docs/agents/account-lifecycle.md) · recipe `api-key-and-export`

### `admin-users`

Enable `admin-users`. The gate is `authvora_users.is_admin`, which the host sets in the database. AuthVora does not ship a promote-admin method. A tenant owner is not a platform admin. Search matches email, first name, last name, or id. A blank query returns an empty page. `limit` is 1–50 and defaults to 20. The response has no billing fields.

Routes: `GET /v1/admin/users`, `GET /v1/admin/users/:id`. Anyone else receives `ADMIN_REQUIRED`.

[Admin users](docs/agents/admin-users.md) · recipe `admin-search`

### `login-abuse-protection`

Enable `login-abuse-protection` for any production host. Doctor warns `LOGIN_ABUSE_DISABLED` when it is off. Counters live in `authvora_auth_attempts`. Redis is not a limiter backend.

Defaults are 10 failures in 15 minutes (`AUTHVORA_LOGIN_ABUSE_MAX_FAILURES`, `AUTHVORA_LOGIN_ABUSE_WINDOW_MINUTES`). Keys are the SHA-256 of the normalized email and, when `trustProxy` is true, the SHA-256 of the first `X-Forwarded-For` entry. Leave `trustProxy` false until the edge overwrites that header.

| Action | What counts |
| --- | --- |
| `login` | Failed password login, and a wrong password on an unverified signup retry |
| `password_reset` | Every reset request |
| `otp` | Every email OTP request, a failed or expired email OTP verify, and a failed TOTP verify |

A lock returns `ACCOUNT_TEMPORARILY_LOCKED` on login and `RATE_LIMITED` on OTP or TOTP verify, with `retryAfterSeconds` and `Retry-After`. Reset and OTP request stay on the generic 200 and send no mail while locked. A successful password login clears the email `login` counter and leaves the IP counter.

[Login abuse](docs/agents/login-abuse.md) · recipe `lockout-and-recover`

### `mcp-oauth`

Enable `mcp-oauth`. This is the OAuth authorization server for a CLI or MCP client. AuthVora does not ship MCP tools. The host publishes protected-resource metadata that points at this issuer.

PKCE S256 is required. `plain` is rejected. Public clients get `avc_` ids. Confidential clients get an `avs_` secret once. Authorization codes start with `avm_` and last 10 minutes. Access tokens use the configured signing algorithm, with `typ` `authvora_mcp_access` and a 15-minute lifetime. They are not browser sessions. `sessions.verifyAccess` rejects them. Refresh tokens start with `avr_`, last 30 days, and rotate. Presenting a rotated refresh token revokes the family (`MCP_GRANT_REUSED`).

`GET /mcp/oauth/authorize` uses the browser session. Without one, it redirects to `AUTHVORA_MCP_LOGIN_URL`. A product gate belongs in `beforeMcpAuthorizeContinue`. Loopback redirects are allowed. Any other origin must be listed in `AUTHVORA_MCP_REDIRECT_ORIGINS`. Scopes come from `AUTHVORA_MCP_SCOPES`. An omitted scope grants every configured scope.

Client helpers live in `authvora/mcp`: `createPkce`, `pkceChallenge`, `authorizationServerMetadata`, `mcpAuthorizeUrl`, `readAuthorizationRedirect`.

Routes: `GET /.well-known/oauth-authorization-server`, `POST /mcp/oauth/register`, `GET /mcp/oauth/authorize`, `GET /mcp/oauth/continue`, `POST /mcp/oauth/token`, `POST /mcp/oauth/revoke`. Register, token, and revoke do not require `X-Authvora-CSRF`.

[MCP OAuth](docs/agents/mcp.md) · recipe `mcp-loopback`

### `webhooks`

Enable `webhooks`. Endpoints and a delivery outbox live in the host database. Redis is not required. HTTP admin routes require `isAdmin`. In-process `webhooks.*` methods trust the host process and do not take a user.

Create returns `secret` once. The secret is stored with AES-256-GCM under `AUTHVORA_WEBHOOK_ENCRYPTION_KEY`, which is not the JWT secret. Each POST sets `X-Authvora-Signature` (`sha256=` plus hex HMAC-SHA256 of `timestamp + '.' + raw body`), `X-Authvora-Timestamp`, and `X-Authvora-Event`. Verify with `verifyWebhookSignature` from `authvora/server`. The default skew tolerance is 300 seconds. The body is `schemaVersion: 1`. It does not include tokens or hashes.

Private, link-local, and metadata URLs are rejected. `AUTHVORA_WEBHOOKS_ALLOW_LOOPBACK` is rejected in production. Drain due rows with `authvora webhooks deliver` or `webhooks.autoDeliver` (default false, poll every 5 seconds). At most 50 endpoints. An empty `events` list matches every deliverable event. `webhook.delivered` and `webhook.failed` cannot be subscribed.

Routes: `GET` and `POST /v1/webhooks/endpoints`, `PATCH` and `DELETE /v1/webhooks/endpoints/:id`, `POST /v1/webhooks/deliver`.

[Webhooks](docs/agents/webhooks.md) · recipe `webhook-delivery`

### Import

`authvora import` is not a feature id and not an HTTP route. Run it after `migrate`. `import users`, `import tenants`, and `import members` upsert JSON or NDJSON and preserve ids and bcrypt or Argon2id hashes. The same file twice reports `created: 0`. Sessions, plaintext passwords, and token secrets throw `INVALID_INPUT` and write nothing for that call. Import does not send mail and does not emit events. Tenants and members need `tenancy`. OAuth identity rows need an oauth feature.

[Import](docs/agents/import.md) · [column map](docs/guides/import-existing-users.md) · recipe `import-existing`

### Unsupported in v1

`oauth-discord` and `saml-sso` are not rows a host can enable. Email changes when `email-change` is on, and only after the new address confirms. There is no login UI, no hosted control plane, no billing, and no file pipeline. New passwords default to bcrypt. Argon2id is opt-in and is accepted on import. Access tokens default to HS256. EdDSA is opt-in. [docs/limitations.md](docs/limitations.md)

## Library methods

Call these in process from `createAuthvora()`. You do not need the HTTP handler. HTTP routes call the same methods, so error codes match. A feature that is off throws `FEATURE_DISABLED`. A login method that is not listed throws `LOGIN_METHOD_DISABLED`. Failures throw `AuthvoraError` (`code`, `message`). The long form of every argument is [docs/reference/sdk-api.md](docs/reference/sdk-api.md).

`context` is `{ ip?, userAgent?, label?, captchaToken? }`. The handler fills `userAgent` from `User-Agent` and `label` from `X-Authvora-Session-Label`. It fills `ip` from the first `X-Forwarded-For` entry only when `trustProxy` is true.

### Users and sessions

**`users.signup({ email, password, firstName?, lastName?, preferredLanguage?, acceptedTermsAndPrivacy?, inviteToken? }, context?)`** issues a session, or throws `MFA_REQUIRED` when TOTP still applies.

**`users.login({ email, password }, context?)`** mints a new session. Unknown email and wrong password are both `INVALID_CREDENTIALS`. A lock is `ACCOUNT_TEMPORARILY_LOCKED`.

**`users.updateProfile(userId, { firstName?, lastName?, preferredLanguage? })`** updates profile fields. `null` clears one. Email and password are rejected.

**`users.get(userId)`** returns the user or `null`.

**`users.changePassword({ userId, currentPassword, newPassword })`** replaces the hash and revokes every session.

**`users.disable` / `blacklist` / `softDelete` / `hardDelete` / `exportGdpr`** need `account-lifecycle`. See [Account lifecycle](docs/agents/account-lifecycle.md).

**`sessions.refresh(refreshToken, context?)`** rotates both tokens and keeps the session id.

**`sessions.logout(token, context?)`** revokes on an unexpired access or refresh token. Expired and unknown tokens return `{ ok: true }` and do not revoke.

**`sessions.verifyAccess(accessToken, { tenantId? }?)`** returns `{ user, sessionId, tenantId, role }`. With email verification on, it also returns `emailVerificationLockout` and `emailVerificationHoursRemaining`.

**`sessions.create({ userId, amr? })`** is host-process only. It mints a session and does not check a password.

**`sessions.listForUser` / `revoke` / `revokeForUser` / `revokeAllForUser`** list and revoke sessions. HTTP uses `revokeForUser` so one user cannot revoke another's session.

### Email, password, discovery

**`email.confirm(token, context?)`** returns a session. A second use is `INVALID_VERIFICATION_TOKEN`.

**`email.send(accessToken)`** resends. Too soon is `RESEND_COOLDOWN`.

**`email.lockoutStatus(userId)`** returns `{ lockout, hoursRemaining }`.

**`email.requestChange(accessToken, { email, currentPassword? })`** stores one pending change. The token goes to the new address. The current address gets a notice with no token. Needs `email-change`.

**`email.confirmChange({ token })`** writes the new address, marks it verified, and revokes every session. It does not mint a session.

**`password.requestReset(email, context?)`** returns `{ message }` for every input.

**`password.reset({ token, password })`** returns `{ ok: true }` and revokes sessions.

**`loginMethods.get()`** returns `{ methods, secondFactors, totpPolicy, oauth }`.

`isEmailVerificationLockout` and `assertEmailVerificationUnlocked` are pure helpers from `authvora/server`.

### OAuth, passkeys, TOTP, email OTP

**`oauth.authorize(provider, { redirectUri?, returnUrl?, acceptedTermsAndPrivacy?, linkAccessToken? })`** returns `{ authorizationUrl }`.

**`oauth.callback(provider, { code?, state?, error?, user?, redirectUri? })`** returns `{ type: 'json', body }` or `{ type: 'redirect', location }`.

**`oauth.exchange(provider, code, context?)`** consumes the one-time code and returns a session.

**`oauth.unlink(provider, accessToken, context?)`** returns `{ ok: true }` when another factor remains.

**`oauth.status(provider)`** returns `{ provider, enabled, configured }`.

**`passkeys.registerBegin` / `registerFinish` / `authenticateBegin` / `authenticateFinish` / `list` / `remove`** run the WebAuthn ceremonies. Finish returns a session, `{ passkey, session? }`, or `{ ok: true }` for step-up.

**`totp.enrollBegin({ accessToken?, mfaToken? })`** returns `{ secret, otpauthUri }`.

**`totp.enrollConfirm({ accessToken?, mfaToken?, code }, context?)`** returns `{ recoveryCodes, session? }`.

**`totp.verify({ mfaToken, code?, recoveryCode? }, context?)`** returns a session.

**`totp.regenerate` / `totp.disable`** take an access token and exactly one of `password`, `code`, or `recoveryCode`.

**`emailOtp.request(email, context?)`** returns `{ message }`.

**`emailOtp.verify({ email, code, acceptedTermsAndPrivacy? }, context?)`** returns a session, or throws `MFA_REQUIRED`.

### Tenants, keys, admin, MCP, webhooks

**`tenants.list` / `create` / `get` / `rename` / `members` / `setRole` / `removeMember` / `invite` / `resendInvite` / `revokeInvite` / `acceptInvite` / `transferFounder`** are the tenancy API. `invite` returns `{ invite, token }` once.

**`toPayvoraAuthenticate({ user, tenantId, role, isFounder })`** returns `{ accountId, isOwner, isAdmin }`.

**`apiKeys.rotate(accessToken, tenantId, context?)`** returns metadata plus `apiKey` once.

**`apiKeys.getMeta(accessToken, tenantId)`** never returns the key.

**`apiKeys.verify(raw)`** returns `{ tenantId, founderUserId }`.

**`admin.users.search(accessToken, { q, cursor, limit })`** returns `{ users, nextCursor }`.

**`admin.users.get(accessToken, userId)`** returns one user. A non-admin receives `ADMIN_REQUIRED`.

**`mcp.metadata` / `register` / `authorize` / `continueAuthorization` / `token` / `revoke` / `verifyAccess`** are the authorization server. `verifyAccess` returns `{ userId, clientId, scopes, expiresAt }` or `null`. That token is not a browser session.

**`webhooks.upsertEndpoint({ url, events?, enabled? })`** creates an endpoint and returns `secret` once. Passing `id` updates and does not return `secret`.

**`webhooks.listEndpoints` / `deleteEndpoint` / `deliverDue`** list, delete, and send due deliveries.

**`webhooks.verifySignature(input)`** matches `verifyWebhookSignature`.

**`import.users` / `import.tenants` / `import.members`** upsert records and return `{ kind, read, created, updated }`.

**`migrate()` / `migrationStatus()` / `doctor()` / `close()`** apply baselines, report them, run the redacted health report, and close the database. `features.list()` is the registry. `features.selected` is the optional ids. `core` is always on and is not in that list. The value `all` selects every optional id.

An issued session is `{ accessToken, refreshToken, sessionId, user, tenantId, role }` plus fields from `enrichSession`. `enrichSession` cannot replace `accessToken`, `refreshToken`, `user`, or `sessionId`.

## HTTP API

`createAuthvoraHandler` mounts these routes. Import is CLI-only. Paths are relative to `basePath`. Errors are `{ code, message }`. `MFA_REQUIRED` also returns `mfaToken`, `totpRequired`, and `enrollmentRequired`. Responses send `content-type: application/json` and `cache-control: no-store`. The handler does not issue CORS headers.

Cookie and `both` mutations require `X-Authvora-CSRF`, except `POST /v1/oauth/:provider/callback` and `POST /mcp/oauth/register|token|revoke`. `GET` does not require the header. Bearer mode does not require it. A bearer request in `both` mode skips it.

| Method | Path | Success |
| --- | --- | --- |
| `POST` | `/v1/signup` | 201 session |
| `POST` | `/v1/login` | 200 session |
| `POST` | `/v1/logout` | 200 `{ ok: true }` |
| `POST` | `/v1/refresh` | 200 session |
| `POST` | `/v1/verify` | 200 `{ user, sessionId, tenantId, role }` |
| `PATCH` | `/v1/me` | 200 `{ user }` |
| `GET` | `/v1/sessions` | 200 `{ currentSessionId, sessions }` |
| `DELETE` | `/v1/sessions` | 200 `{ revoked }`. `all=true` includes the current session |
| `DELETE` | `/v1/sessions/:id` | 200 `{ revoked }` |
| `GET` | `/v1/login-methods` | 200 discovery |
| `GET` | `/v1/health` | 200 `{ ok, checks }`, or 503 when an error check fails. No session |
| `POST` | `/v1/email/confirm` | 200 session. Requires `email-verification` |
| `POST` | `/v1/email/resend` | 200 `{ message, retryAfterSeconds }` |
| `POST` | `/v1/email/change` | 200 `{ ok: true, retryAfterSeconds }`. Requires `email-change` |
| `POST` | `/v1/email/change/confirm` | 200 `{ ok: true }` |
| `POST` | `/v1/password/request-reset` | 200 `{ message }` for every email. Requires `password-reset` |
| `POST` | `/v1/password/reset` | 200 `{ ok: true }` |
| `GET` | `/v1/oauth/:provider/status` | 200 `{ provider, enabled, configured }` |
| `GET` | `/v1/oauth/:provider/authorize` | 302 to the provider |
| `GET`, `POST` | `/v1/oauth/:provider/callback` | 200 `{ exchangeCode, provider, state }` or 302 |
| `POST` | `/v1/oauth/:provider/exchange` | 200 session |
| `DELETE` | `/v1/oauth/:provider` | 200 `{ ok: true }` |
| `POST` | `/v1/passkeys/register/begin` | 200 creation options. Requires `passkeys` |
| `POST` | `/v1/passkeys/register/finish` | 200 `{ passkey, session? }` |
| `POST` | `/v1/passkeys/authenticate/begin` | 200 request options |
| `POST` | `/v1/passkeys/authenticate/finish` | 200 session, or `{ ok: true }` for step-up |
| `GET` | `/v1/passkeys` | 200 `{ passkeys }` |
| `DELETE` | `/v1/passkeys/:id` | 200 `{ ok: true }` |
| `POST` | `/v1/mfa/totp/enroll/begin` | 200 `{ secret, otpauthUri }`. Requires `totp` |
| `POST` | `/v1/mfa/totp/enroll/confirm` | 200 `{ recoveryCodes, session? }` |
| `POST` | `/v1/mfa/totp/verify` | 200 session |
| `POST` | `/v1/mfa/totp/recovery-codes` | 200 `{ recoveryCodes }` |
| `DELETE` | `/v1/mfa/totp` | 200 `{ ok: true }` |
| `POST` | `/v1/login/email-otp/request` | 200 `{ message }` for every email. Requires `email-otp` |
| `POST` | `/v1/login/email-otp/verify` | 200 session, or 401 `MFA_REQUIRED` |
| `GET` | `/v1/tenants` | 200 `{ tenants }`. Requires `tenancy` |
| `POST` | `/v1/tenants` | 201 `{ tenant }` |
| `GET` | `/v1/tenants/:id` | 200 `{ tenant, role, isFounder, canInviteMembers }` |
| `PATCH` | `/v1/tenants/:id` | 200 same shape |
| `GET` | `/v1/tenants/:id/members` | 200 `{ members, invites }` |
| `PATCH` | `/v1/tenants/:id/members/:userId` | 200 `{ member }` |
| `DELETE` | `/v1/tenants/:id/members/:userId` | 200 `{ ok: true }` |
| `POST` | `/v1/tenants/:id/invites` | 201 `{ invite, token }` |
| `POST` | `/v1/tenants/:id/invites/:inviteId/resend` | 200 `{ invite, token }` |
| `POST` | `/v1/tenants/:id/invites/:inviteId/revoke` | 200 `{ ok: true }` |
| `POST` | `/v1/invites/:token/accept` | 200 tenant access |
| `POST` | `/v1/tenants/:id/transfer-founder` | 200 tenant access |
| `POST` | `/v1/tenants/:id/api-keys/rotate` | 200 metadata plus `apiKey` once. Requires `tenant-api-keys` |
| `GET` | `/v1/tenants/:id/api-keys` | 200 metadata, never the key |
| `GET` | `/v1/me/export` | 200 `{ user, sessions, identities, emailChange }`. Requires `account-lifecycle` |
| `GET` | `/v1/admin/users` | 200 `{ users, nextCursor }`. Requires `admin-users` and `isAdmin` |
| `GET` | `/v1/admin/users/:id` | 200 user |
| `GET` | `/.well-known/oauth-authorization-server` | 200 discovery. Requires `mcp-oauth` |
| `POST` | `/mcp/oauth/register` | 201 client |
| `GET` | `/mcp/oauth/authorize` | 302 |
| `GET` | `/mcp/oauth/continue` | 302 |
| `POST` | `/mcp/oauth/token` | 200 token response |
| `POST` | `/mcp/oauth/revoke` | 200 `{}` |
| `GET` | `/v1/webhooks/endpoints` | 200 `{ endpoints }`. Requires `webhooks` and `isAdmin`. No secret |
| `POST` | `/v1/webhooks/endpoints` | 201 endpoint plus `secret` once |
| `PATCH` | `/v1/webhooks/endpoints/:id` | 200 endpoint |
| `DELETE` | `/v1/webhooks/endpoints/:id` | 200 `{ ok: true }` |
| `POST` | `/v1/webhooks/deliver` | 200 `{ delivered, failed, pending }` |

Bodies, CSRF exceptions, and statuses: [docs/reference/rest-api.md](docs/reference/rest-api.md). Error codes: [docs/reference/errors.md](docs/reference/errors.md). Event names: [docs/reference/events.md](docs/reference/events.md).

## SDK

Public entry points match `package.json` `exports`.

### `authvora/server`

`createAuthvora(options)` returns the instance. Every method is listed in [Library methods](#library-methods). Also exported: `AUTHVORA_VERSION`, `verifyWebhookSignature`, `toPayvoraAuthenticate`, `isEmailVerificationLockout`, `assertEmailVerificationUnlocked`, and `redactConfig`. The instance method `redactedConfig()` returns that redacted view. Construction does not migrate.

### `authvora/http`

`createAuthvoraHandler({ authvora, basePath?, csrf?, secure?, trustProxy? })`. `trustProxy` defaults to false. `csrf: { enabled: false }` turns the cookie check off. Leave it on for `cookie` and `both`.

### `authvora/types`

Shared types and `toPayvoraAuthenticate`. `AUTHVORA_TYPES_VERSION` is `1`.

### `authvora/testing`

`createTestContext`, `createCookieJar`, `createFakeMailer`, `createFakeOAuth`, `createFakeWebAuthn`, `totpCode`. No network. [docs/agents/testing.md](docs/agents/testing.md)

### `authvora/manifest`

`readManifest()` returns the capability document shipped in the package.

### `authvora/mcp`

`AUTHVORA_VERSION`, `createPkce`, `pkceChallenge`, `authorizationServerMetadata`, `mcpAuthorizeUrl`, `readAuthorizationRedirect`. The authorization server is the `mcp-oauth` feature inside `authvora/server`, not this module.

## CLI

The binary is `authvora`. `--json` is accepted and does not change the shape. `--features` replaces `AUTHVORA_FEATURES` for that command. Output is JSON except `--help`.

| Command | What it does |
| --- | --- |
| `inspect --json` | Package manager, framework, and whether Payvora or Filevora is installed. Does not print secrets |
| `init --dry-run` | Prints the file plan. Writes nothing |
| `init --apply` | Writes `authvora.host.example.ts`, `.env.authvora.example`, and `README.authvora.md` when they are missing |
| `init --apply --force` | Overwrites those three files |
| `doctor --json` | Database, migrations, JWT secret, login methods, mail, WebAuthn, TOTP pepper, login abuse, MCP, and the webhook key. Exit 1 when `ok` is false |
| `manifest --json` | Prints `capabilities.json` |
| `features list` | Registry JSON. No database |
| `features enable <ids> --plan` | Tables, routes, events, and the env line. Does not migrate |
| `features enable <ids> --apply` | Migrates those features and their requirements |
| `features disable <id> --plan` | Says whether another feature still requires this id |
| `features disable <id> --apply` | Rejected. Does not drop tables |
| `migrate` | One baseline per enabled feature, including core |
| `migrate status` | Reports each baseline. Does not migrate |
| `import users\|tenants\|members --file <path>` | Upserts JSON or NDJSON. Does not migrate and does not import sessions |
| `webhooks deliver` | Sends due signed deliveries |

The CLI has no `sendMail` hook, so doctor warns `MAIL_ADAPTER_MISSING` when mail features are on. Pass `sendMail` in the host process. The sample JWT secret written by `init` is weak. Full flags: [docs/reference/cli.md](docs/reference/cli.md).

## Install with an agent

1. Read [llms.txt](llms.txt) and [skills/authvora/SKILL.md](skills/authvora/SKILL.md).
2. Read [packages/authvora/capabilities.json](packages/authvora/capabilities.json). Mount a feature only when its status is `tested`.
3. Run `authvora inspect`, then `authvora init --dry-run`, then `authvora init --apply` if the host files are missing. `--apply` does not overwrite existing files unless `--force` is set.
4. Set `AUTHVORA_DATABASE_URL` and a high-entropy `AUTHVORA_JWT_SECRET`. Run `authvora migrate`. Importing the package does not migrate. `autoMigrate` defaults to false.
5. Mount `createAuthvoraHandler`. Browser hosts use `authMode: 'cookie'` and `X-Authvora-CSRF`. API clients use `bearer`.
6. Pass `sendMail` when email verification, password reset, email OTP, or tenant invites need mail.
7. Enable `login-abuse-protection` before production login.
8. Run `authvora doctor --json` and read [docs/agents/production-checklist.md](docs/agents/production-checklist.md).
9. Existing rows: `authvora import users`, then `tenants`, then `members`. Preserve ids and bcrypt or Argon2id hashes. Do not import sessions.

## For coding agents

Start at [llms.txt](llms.txt). Trust [capabilities.json](packages/authvora/capabilities.json) over prose. The feature you are about to hand-roll is already in this package when its id is `tested`.

- [AGENTS.md](AGENTS.md) — repository rules for changing the SDK
- [Agent skill](skills/authvora/SKILL.md) — integration steps and stop conditions
- [Integration manifest](authvora.integration.json) — imports, tested ids, examples, and recipe names shipped with the package
- [Host integration](docs/agents/host-integration.md) — mount, auth mode, hooks, env
- [Decision guide](docs/agents/decision-guide.md)
- [Email verification](docs/agents/email-verification.md)
- [Password reset](docs/agents/password-reset.md)
- [Email change](docs/agents/email-change.md)
- [OAuth](docs/agents/oauth.md)
- [Login methods](docs/agents/login-methods.md)
- [Passkeys](docs/agents/passkeys.md)
- [TOTP](docs/agents/totp.md)
- [Email OTP](docs/agents/email-otp.md)
- [Tenancy](docs/agents/tenancy.md)
- [Tenant API keys](docs/agents/tenant-api-keys.md)
- [Account lifecycle](docs/agents/account-lifecycle.md)
- [Admin users](docs/agents/admin-users.md)
- [Login abuse](docs/agents/login-abuse.md)
- [MCP OAuth](docs/agents/mcp.md)
- [Webhooks](docs/agents/webhooks.md)
- [Import](docs/agents/import.md)
- [Auth modes](docs/agents/auth-modes.md)
- [Security](docs/agents/security.md) — [ADR 0021](adr/0021-threat-model.md)
- [SDK API](docs/reference/sdk-api.md)
- [REST API](docs/reference/rest-api.md)
- [Errors](docs/reference/errors.md)
- [Events](docs/reference/events.md)
- [CLI](docs/reference/cli.md)
- [Stability](docs/stability.md)
- [Limitations](docs/limitations.md)

```bash
authvora manifest --json
authvora doctor --json
authvora features list
```

```ts
import { readManifest } from 'authvora/manifest'
```

Stop when the request needs a hosted AuthVora cloud, billing, a file pipeline, login UI inside this package, SAML, Discord OAuth, or a second copy of a `tested` flow. Do not hand-roll email change. Architecture that is already accepted lives in `adr/`. Change it with a new ADR.

## Develop this repository

```bash
pnpm install
pnpm run ci
pnpm bench
node packages/authvora/bin/authvora.js --help
```

`pnpm run ci` typechecks, lints, checks branding, and runs `pnpm manifest:check`. Husky pre-commit runs that script. `pnpm run verify` adds the package tests, release-script tests, and recipes. `pnpm bench` times signup, login, refresh, and session checks at bcrypt cost 12. The numbers are in [docs/performance.md](docs/performance.md). Public imports are `authvora/server`, `authvora/http`, `authvora/types`, `authvora/testing`, `authvora/manifest`, and `authvora/mcp`. Contributor rules are in [AGENTS.md](AGENTS.md). Publishing is a maintainer action ([docs/releasing.md](docs/releasing.md)).

License: MIT.
