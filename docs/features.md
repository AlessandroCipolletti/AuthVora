# Features

v1 feature ids. The registry is the only assignment of tables, routes, events, config keys, and env keys ([ADR 0006](../adr/0006-feature-selection.md)). **`core` password signup and sessions, `email-verification`, `password-reset`, `email-change`, the four OAuth providers, `passkeys`, `totp`, `email-otp`, `tenancy`, `tenant-api-keys`, `account-lifecycle`, `admin-users`, `login-abuse-protection`, `mcp-oauth`, and `webhooks` are `tested`.** The implementation catalog, with enablement, routes, and the calls an agent mounts, is the repository [README](../README.md#features). See [capabilities.json](../packages/authvora/capabilities.json) and [ADR 0008](../adr/0008-agent-surface.md).

`core` is always on. `authvora migrate` creates its tables. See [Storage and migrations](guides/storage-and-migrations.md). OAuth features share one baseline. `passkeys`, `totp`, `email-otp`, `email-change`, `tenancy`, `tenant-api-keys`, `login-abuse-protection`, `mcp-oauth`, and `webhooks` each have a version 1 baseline. `account-lifecycle` and `admin-users` record an empty baseline because they use columns that already exist. Login methods are a second gate ([ADR 0015](../adr/0015-login-methods.md)): a listed method whose feature is off is a startup error.

| Feature id | Role | ADR |
| --- | --- | --- |
| `core` | Users, passwords, sessions, open or invite-only signup, terms gate, migrations, feature rows, audit. **Tested** for password signup and sessions. `GET /v1/sessions` and `DELETE /v1/sessions` are mounted | [0004](../adr/0004-session-and-cookies.md), [0006](../adr/0006-feature-selection.md) |
| `email-verification` | Single-use verification token hashes, grace, and the lockout signal. **Tested.** See [Email verification](agents/email-verification.md) | [0007](../adr/0007-host-hooks.md) |
| `password-reset` | Single-use reset token hashes. Confirm revokes sessions. **Tested.** See [Password reset](agents/password-reset.md) | [0004](../adr/0004-session-and-cookies.md) |
| `email-change` | Pending address change. Confirm writes the email and revokes sessions. **Tested.** See [Email change](agents/email-change.md) | [0026](../adr/0026-email-change.md) |
| `oauth-google` | Google authorization code. **Tested.** Shared OAuth tables. See [OAuth](agents/oauth.md) | [0005](../adr/0005-oauth-identity.md) |
| `oauth-facebook` | Facebook authorization code. **Tested.** | [0005](../adr/0005-oauth-identity.md) |
| `oauth-github` | GitHub authorization code. **Tested.** | [0020](../adr/0020-github-and-apple.md) |
| `oauth-apple` | Sign in with Apple (`form_post`). **Tested.** | [0020](../adr/0020-github-and-apple.md) |
| `passkeys` | WebAuthn register and authenticate. **Tested.** See [Passkeys](agents/passkeys.md) | [0016](../adr/0016-passkeys.md) |
| `totp` | TOTP enroll, verify, recovery codes. **Tested.** See [TOTP](agents/totp.md) | [0017](../adr/0017-totp.md) |
| `email-otp` | 6-digit email codes, 5-minute TTL. **Tested.** See [Email OTP](agents/email-otp.md) | [0018](../adr/0018-email-otp.md) |
| `tenancy` | Tenants, members, hashed invites, member audit. **Tested.** See [Tenancy](agents/tenancy.md) | [0003](../adr/0003-tenant-naming.md) |
| `tenant-api-keys` | One key per tenant, hash and prefix. **Tested.** See [Tenant API keys](agents/tenant-api-keys.md) | [0021](../adr/0021-threat-model.md) |
| `account-lifecycle` | Disable, delete, blacklist, GDPR export. **Tested.** See [Account lifecycle](agents/account-lifecycle.md) | [0004](../adr/0004-session-and-cookies.md) |
| `login-abuse-protection` | Database attempt counters. **Tested.** See [Login abuse](agents/login-abuse.md) | [0011](../adr/0011-login-abuse.md) |
| `admin-users` | Platform-admin user search. **Tested.** See [Admin users](agents/admin-users.md) | [0006](../adr/0006-feature-selection.md) |
| `mcp-oauth` | MCP OAuth authorization server. **Tested.** See [MCP OAuth](agents/mcp.md) | [0019](../adr/0019-mcp-oauth.md) |
| `webhooks` | Signed HTTP delivery, database outbox. **Tested.** See [Webhooks](agents/webhooks.md) | [0014](../adr/0014-events-and-webhooks.md) |

Unsupported in v1, not rows a host can enable: `oauth-discord`, `saml-sso`. See [docs/limitations.md](limitations.md).

`hostedControlPlane` stays unsupported ([ADR 0009](../adr/0009-no-ui-no-hosted-control-plane.md)).
