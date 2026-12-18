# Storage and migrations

`AUTHVORA_DATABASE_URL` selects the host database.

- `sqlite:` is a file path, or `sqlite::memory:`
- A memory database lives only in the process that opened it. `authvora migrate` and `authvora migrate status` are separate processes, so use a file URL when the second command must see the first
- `postgres:` and `postgresql:` need the optional `pg` package
- `mysql:` and `mariadb:` need the optional `mysql2` package

SQLite prefers optional `better-sqlite3`. If that package cannot be loaded, AuthVora uses `node:sqlite` and `authvora doctor` warns with `SQLITE_DRIVER_FALLBACK`. File databases set `journal_mode = WAL`. Memory databases do not. Set `AUTHVORA_SQLITE` or `storage.sqlite` to `better-sqlite3` or `node:sqlite` when the host needs to choose.

```ts
const authvora = createAuthvora({
  storage: { databaseUrl: process.env.AUTHVORA_DATABASE_URL },
  features: [],
  autoMigrate: false,
})
await authvora.migrate()
```

Importing the package does not migrate. `autoMigrate` defaults to **false**.

`authvora migrate` applies the core baseline, then one baseline for each enabled feature. Core creates:

- `authvora_schema_migrations`
- `authvora_features`
- `authvora_users`
- `authvora_user_passwords`
- `authvora_sessions`
- `authvora_session_accesses`
- `authvora_audit_logs`

Those tables store identity data only. There are no billing columns. Email verification and password-reset values are hashes on `authvora_users`, not raw tokens. Those two features do not add tables, so migrate still records an empty version `0` baseline for them.

Enabling any of `oauth-google`, `oauth-facebook`, `oauth-github`, or `oauth-apple` applies one shared version `1` baseline. `CREATE TABLE IF NOT EXISTS` makes any subset safe. The tables are `authvora_oauth_identities`, `authvora_oauth_states`, and `authvora_oauth_exchange_codes`. Identities are unique on provider plus subject, and on user plus provider. State and exchange codes are stored as SHA-256 hashes.

`passkeys` creates `authvora_webauthn_credentials` and `authvora_webauthn_challenges`. Challenges are SHA-256 hashes. `totp` creates `authvora_totp_secrets`, `authvora_totp_recovery_codes`, and `authvora_mfa_tokens`. The secret column is ciphertext. Recovery codes and MFA tokens are SHA-256 hashes. `email-otp` creates `authvora_email_login_otps` and stores the code hash. `email-change` creates `authvora_email_changes` with one pending row per user and a SHA-256 token hash. The current address stays on `authvora_users` until confirm. `tenancy` creates `authvora_tenants`, `authvora_tenant_members`, `authvora_tenant_invites`, and `authvora_tenant_member_audit`. Invite tokens are SHA-256 hashes. `tenant-api-keys` creates `authvora_tenant_api_keys` with one row per tenant, a prefix, and a SHA-256 hash. `account-lifecycle` and `admin-users` record an empty baseline. They use `disabled`, `deleted_at`, `blacklisted`, and `is_admin` on `authvora_users`. `login-abuse-protection` creates `authvora_auth_attempts`. The key is a SHA-256 of a normalized email or of the client IP, prefixed so the two do not collide. `mcp-oauth` creates `authvora_mcp_oauth_clients`, `authvora_mcp_authorization_sessions`, and `authvora_mcp_refresh_tokens`. Authorization codes, refresh tokens, and confidential client secrets are SHA-256 hashes. Deleting a user cascades sessions and refresh tokens. `webhooks` creates `authvora_webhook_endpoints` and `authvora_webhook_deliveries`. The endpoint secret column is AES-256-GCM ciphertext. Deliveries are unique on endpoint plus event id.

`authvora migrate status` reports each baseline. Running migrate again is a no-op. `authvora features list` prints the registry as JSON. `features enable <ids> --plan` lists tables, routes, and the `AUTHVORA_FEATURES` line and does not migrate. `--apply` migrates those ids and any required feature, such as `tenancy` for `tenant-api-keys`. Set that line, or pass `features` to `createAuthvora`. Passing `features` wins over the environment variable. The CLI reads the environment, and `--features` overrides it for `migrate` and `doctor`. `features disable` does not drop tables. There is no drop-tables command. Remove the id from `AUTHVORA_FEATURES` when the plan says nothing else requires it.

`authvora doctor` checks that the database answers, that enabled baselines with SQL are applied (core, OAuth, passkeys, TOTP, email OTP, `mcp-oauth`, and `webhooks`), and that `AUTHVORA_JWT_SECRET` is present and strong outside test mode. When EdDSA is selected, that check is the Ed25519 private key instead. When `webhooks` is on, it also checks `AUTHVORA_WEBHOOK_ENCRYPTION_KEY`. See [Doctor](../agents/doctor.md). `redactConfig` keeps sqlite file URLs, redacts postgres and mysql URLs even when the database name ends in `.sqlite`, redacts any URL that includes a user or password, reports the JWT secret only as `hasJwtSecret`, reports `jwtAlg` and `jwtKid` without a PEM, reports the TOTP pepper only as `hasTotpPepper`, reports the webhook key only as `hasWebhookEncryptionKey`, and omits OAuth client secrets and the Apple private key.

Store emails in a normalized form before insert. A host can use the same database URL as Payvora or Filevora. AuthVora only creates `authvora_*` tables.

Password signup, login, sessions, email verification, password reset, OAuth, passkeys, TOTP, email OTP, and tenancy are in [Host integration](../agents/host-integration.md).
