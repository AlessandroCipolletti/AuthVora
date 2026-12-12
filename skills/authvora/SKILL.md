---
name: authvora
description: AuthVora identity and tenancy SDK. Storage, migrate, and the feature registry exist. Signup, sessions, and HTTP auth are not implemented. Use when changing this repository or when asked to integrate AuthVora. Do not integrate auth against the unfinished API. Architecture is locked in adr/.
---

# AuthVora skill

Storage, migrate, and the feature registry exist. Signup, sessions, and HTTP auth throw `NOT_IMPLEMENTED`. Do not follow this skill to integrate auth into a host yet. Read [llms.txt](../../llms.txt), then the ADRs. Nothing in `packages/authvora/capabilities.json` is `tested`.

When auth methods exist, the integration procedure will be: read `llms.txt`, check capabilities, run `authvora doctor`, migrate, mount `authvora/http`, and map the host's workspace or organization label onto AuthVora `tenant`. That procedure is not runnable today. Hosts can already point `AUTHVORA_DATABASE_URL` at sqlite, postgres, or mysql and run `authvora migrate`. See [storage and migrations](../../docs/guides/storage-and-migrations.md).

## Stop conditions

Stop and tell the user when the request needs any of these:

- A hosted AuthVora cloud, an AuthVora account, or a required control plane ([ADR 0009](../../adr/0009-no-ui-no-hosted-control-plane.md))
- Billing, plans, Stripe, credits, trials, or checkout (use Payvora; [ADR 0002](../../adr/0002-scope-split.md))
- A file upload or processing pipeline (use Filevora)
- Login pages or React, Vue, or other UI components inside this package
- SAML, email change, or Discord OAuth (unsupported in v1; [docs/limitations.md](../../docs/limitations.md))
- Hand-rolled JWT sessions, an OAuth authorization server, passkeys, or TOTP when the matching AuthVora feature is the thing to enable, once that feature is `tested`
- Importing legacy sessions or copying raw tokens into AuthVora tables ([ADR 0013](../../adr/0013-import-uuids.md))
- Matching OAuth users by email alone ([ADR 0005](../../adr/0005-oauth-identity.md))
- Storing access tokens in `localStorage` for cookie mode ([ADR 0012](../../adr/0012-csrf-and-auth-modes.md))
- Publishing the `authvora` package (maintainer action only)
- Putting secrets in MCP tool descriptions, doctor output, or logs ([ADR 0021](../../adr/0021-threat-model.md))
- Implementing storage, migrations, or auth runtime during a documentation-only step

## Which feature for which need

Registered. Optional feature migrations are empty. Do not enable these for a host integration yet. See [docs/features.md](../../docs/features.md).

| Need | Feature id | ADR |
| --- | --- | --- |
| Password login and sessions | `core` | [0004](../../adr/0004-session-and-cookies.md) |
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
