# ADR 0006: Feature selection

## Status

Accepted. Date: 2026-12-12.

## Context

Hosts need password login without being forced to enable MCP, webhooks, or every OAuth provider. If tables, routes, and env keys are declared in more than one place, agents enable a feature in config and miss the migration. Migrating on import surprises hosts that only wanted the types.

## Decision

1. The feature registry is the only place that assigns a feature id, its tables, routes, webhooks, tasks, config keys, env keys, docs path, and capability id. Do not copy that assignment into a second module.
2. **Core is always on.** Optional features are selected at runtime with `AUTHVORA_FEATURES` or `createAuthvora({ features })`. There is no second package and no compile-time narrowing. A disabled method throws `FEATURE_DISABLED`.
3. `authvora migrate` applies one baseline per enabled feature. `authvora migrate status` reports each baseline. **Do not migrate on import.** `autoMigrate` defaults to **false**.
4. Disabling a feature does not drop tables or delete rows. There is no drop-tables command.
5. A feature is marked `tested` in the capability manifest only when a test under `packages/authvora/test/` covers it, plus the rest of the agent quality bar in [ADR 0008](0008-agent-surface.md). Until then the feature is planned, not tested.
6. Login methods are a second gate on top of features. A method listed in `AUTHVORA_LOGIN_METHODS` whose feature is off is a startup error. See [ADR 0015](0015-login-methods.md).

Core account rules (not separate feature ids):

1. `signupMode` is `open` (default) or `inviteOnly`. Open signup creates a user. Invite-only signup without a valid invite returns `SIGNUP_INVITE_ONLY`.
2. `requireAcceptedTerms` defaults to **true**. Signup and first-time OAuth then require `acceptedTermsAndPrivacy: true` and store `termsAcceptedAt`. A missing acceptance returns `LEGAL_ACCEPTANCE_REQUIRED`. A host with no terms screen may set the flag false. A true acceptance still records `termsAcceptedAt` when the flag is false.
3. Email verification defaults, all configurable and positive: grace **24 hours** from `createdAt` before the lockout signal turns on, resend cooldown **60 seconds**, verification token TTL **24 hours**. Password-reset tokens are hashed, single use, and expire after **1 hour** by default. A password-reset request always returns a generic success body. `AUTHVORA_SKIP_EMAIL_VERIFICATION` is dev and test only.

v1 feature ids:

| Id | Role |
| --- | --- |
| `core` | Always on. Users, passwords, sessions, access-token rows, schema migrations, features table, audit |
| `email-verification` | Verification tokens, grace, lockout signal |
| `password-reset` | Reset tokens |
| `oauth-google` | Google authorization code |
| `oauth-facebook` | Facebook authorization code |
| `oauth-github` | GitHub authorization code |
| `oauth-apple` | Sign in with Apple |
| `passkeys` | WebAuthn |
| `totp` | TOTP and recovery codes |
| `email-otp` | Email login codes |
| `tenancy` | Tenants, members, invites, member audit |
| `tenant-api-keys` | One key per tenant (hash and prefix) |
| `account-lifecycle` | Soft delete, hard delete, disable, blacklist, GDPR export |
| `login-abuse-protection` | Failed-attempt counters |
| `admin-users` | Platform-admin user search |
| `mcp-oauth` | MCP OAuth authorization server |
| `webhooks` | Signed outbound HTTP webhooks |

`oauth-discord` and `saml-sso` are unsupported in v1. The registry may name them only as unsupported, not as enabled features. `email-change` is a feature in [ADR 0026](0026-email-change.md).

Supported database URLs: `sqlite:`, `postgres:` / `postgresql:` (optional `pg`), `mysql:` / `mariadb:` (optional `mysql2`). SQLite prefers optional `better-sqlite3` and falls back to `node:sqlite` with a doctor warning.

## Consequences

- Empty `features` leaves the optional features off. Core stays on. Mark a feature `tested` only when [ADR 0008](0008-agent-surface.md) is met.
- Add a feature by editing the registry first, then its migration, routes, activation, live-state check, and docs.
