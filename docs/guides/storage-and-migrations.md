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

Those tables store identity data only. There are no billing columns. Email verification and password-reset values are hashes on `authvora_users`, not raw tokens. Those two features do not add tables, so migrate still records an empty version `0` baseline for them. Other optional features are registered now. Until their steps ship, migrate records an empty baseline and creates no extra tables. A later step raises that version when it adds SQL.

`authvora migrate status` reports each baseline. Running migrate again is a no-op. `authvora features list` prints the registry as JSON. `features enable` and `features disable` are not available yet. Set `AUTHVORA_FEATURES`, or pass `features` to `createAuthvora`, and run migrate. Passing `features` wins over the environment variable. The CLI reads the environment, and `--features` overrides it for that command. Disabling a feature does not drop tables. There is no drop-tables command.

`authvora doctor` checks that the database answers, that the core baseline is applied, and that `AUTHVORA_JWT_SECRET` is present and strong outside test mode. See [Doctor](../agents/doctor.md). `redactConfig` keeps sqlite URLs, redacts every other database URL, and reports the JWT secret only as `hasJwtSecret`.

Store emails in a normalized form before insert. A host can use the same database URL as Payvora or Filevora. AuthVora only creates `authvora_*` tables.

Password signup, login, sessions, email verification, and password reset are in [Host integration](../agents/host-integration.md). OAuth and tenancy are not implemented.
