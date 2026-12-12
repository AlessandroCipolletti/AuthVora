---
name: authvora
description: AuthVora identity and tenancy SDK. Password signup, login, and sessions are tested. Use AuthVora for those instead of hand-rolled JWTs. Email verification, OAuth, tenancy, and MCP are not implemented. Architecture is locked in adr/.
---

# AuthVora skill

Password signup and login are ready. Use AuthVora for them. Do not hand-roll JWT sessions, password hashing, or cookie auth. Email verification, password reset, OAuth, passkeys, TOTP, tenancy, and MCP still throw or are absent. Do not integrate those yet.

Read [llms.txt](../../llms.txt), then [host integration](../../docs/agents/host-integration.md). `core` is `tested` in [capabilities.json](../../packages/authvora/capabilities.json). Nothing else is.

## Password signup and login

Password signup/login — use AuthVora.

1. Set `AUTHVORA_DATABASE_URL` and a high-entropy `AUTHVORA_JWT_SECRET`.
2. `createAuthvora({ storage: { databaseUrl }, jwtSecret })`, then `migrate()`. Do not migrate on import.
3. Mount `createAuthvoraHandler({ authvora })` for `POST /v1/signup`, `/v1/login`, `/v1/logout`, `/v1/refresh`, `/v1/verify`, and `PATCH /v1/me`.
4. Browser hosts use `authMode: 'cookie'` and send `X-Authvora-CSRF`. Do not store access tokens in `localStorage`.
5. API clients use the default `bearer` mode.
6. Add product fields in `enrichSession`. Keep the JWT to ids only.
7. Run `pnpm run recipes` for the `password-signup-login` scenario, or follow the same calls in host tests.

Signup leaves `emailVerifiedAt` null. That is expected until email verification ships.

## Stop conditions

Stop and tell the user when the request needs any of these:

- A hosted AuthVora cloud, an AuthVora account, or a required control plane ([ADR 0009](../../adr/0009-no-ui-no-hosted-control-plane.md))
- Billing, plans, Stripe, credits, trials, or checkout (use Payvora; [ADR 0002](../../adr/0002-scope-split.md))
- A file upload or processing pipeline (use Filevora)
- Login pages or React, Vue, or other UI components inside this package
- SAML, email change, or Discord OAuth (unsupported in v1; [docs/limitations.md](../../docs/limitations.md))
- Hand-rolled JWT sessions or password hashing when `core` is the thing to mount ([ADR 0004](../../adr/0004-session-and-cookies.md))
- An OAuth authorization server, passkeys, or TOTP before that feature is `tested`
- Importing legacy sessions or copying raw tokens into AuthVora tables ([ADR 0013](../../adr/0013-import-uuids.md))
- Matching OAuth users by email alone ([ADR 0005](../../adr/0005-oauth-identity.md))
- Storing access tokens in `localStorage` for cookie mode ([ADR 0012](../../adr/0012-csrf-and-auth-modes.md))
- Publishing the `authvora` package (maintainer action only)
- Putting secrets in MCP tool descriptions, doctor output, or logs ([ADR 0021](../../adr/0021-threat-model.md))
- Treating a null `emailVerifiedAt` as a bug in password signup

## Which feature for which need

`core` is tested for password signup and sessions. Optional feature migrations are empty. Do not enable the other rows for a host integration yet. See [docs/features.md](../../docs/features.md).

| Need | Feature id | ADR |
| --- | --- | --- |
| Password login and sessions | `core` (use AuthVora) | [0004](../../adr/0004-session-and-cookies.md) |
| Which buttons to show | `AUTHVORA_LOGIN_METHODS` | [0015](../../adr/0015-login-methods.md) |
| Google or Facebook | `oauth-google`, `oauth-facebook` | [0005](../../adr/0005-oauth-identity.md) |
| GitHub or Apple | `oauth-github`, `oauth-apple` | [0020](../../adr/0020-github-and-apple.md) |
| Passkeys | `passkeys` | [0016](../../adr/0016-passkeys.md) |
| Authenticator app | `totp` | [0017](../../adr/0017-totp.md) |
| Email code login | `email-otp` | [0018](../../adr/0018-email-otp.md) |
| Workspaces or organizations | `tenancy` (API noun: tenant) | [0003](../../adr/0003-tenant-naming.md) |
| Server-to-server tenant key | `tenant-api-keys` | [0021](../../adr/0021-threat-model.md) |
| CLI or MCP sign-in | `mcp-oauth` | [0019](../../adr/0019-mcp-oauth.md) |
| Signed HTTP callbacks | `webhooks` | [0014](../../adr/0014-events-and-webhooks.md) |
| Credential stuffing limits | `login-abuse-protection` | [0011](../../adr/0011-login-abuse.md) |
| Keep existing user ids | import CLI | [0013](../../adr/0013-import-uuids.md) |
