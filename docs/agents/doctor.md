# Doctor

`authvora doctor` prints JSON and exits 1 when an error check fails.

Checks:

1. **Database.** The URL opens and `SELECT 1` succeeds. Sqlite reports `better-sqlite3` or `node:sqlite`. Postgres and MySQL report the dialect. A missing driver (`pg` or `mysql2`) fails this check.
2. **Migrations.** The core baseline is applied and every core table exists. Pending baselines fail the command. `authvora migrate status` lists the same baselines and exits 0 even when some are pending.
3. **JWT secret.** Outside test mode, `AUTHVORA_JWT_SECRET` must be set and not short or low-entropy. Production fails the command (`JWT_SECRET_MISSING` or `JWT_SECRET_WEAK`). Development warns and can still exit 0. Test mode skips this check. Signup, login, refresh, and verify refuse a missing or weak secret in both development and production. Test mode is the only mode that will sign with a short secret.
4. **Auth mail flags.** `AUTHVORA_LOG_AUTH_EMAILS_TO_CONSOLE` and `AUTHVORA_SKIP_EMAIL_VERIFICATION` are rejected at startup in production (`INVALID_CONFIG`), so doctor does not run with them there. In development, doctor warns with `AUTH_EMAILS_CONSOLE` and `SKIP_EMAIL_VERIFICATION` and can still exit 0. Test mode skips this check.
5. **OAuth.** A listed provider without credentials is an error, `OAUTH_CREDENTIALS_MISSING`. A listed and configured provider is `OAUTH_READY` and does not fail the command. A feature that is on while the method is not listed warns `OAUTH_METHOD_UNLISTED`. Production warns `GITHUB_UNVERIFIED_EMAIL` when GitHub accepts unverified addresses, and `OAUTH_INSECURE_REDIRECT` when a redirect or return URL uses `http://`. Those warnings can still exit 0. Doctor JSON does not include client secrets or the Apple private key.

`node:sqlite` adds warning `SQLITE_DRIVER_FALLBACK`. That warning does not by itself fail the command. File databases use WAL.

The report includes `config` from `redactConfig`. Sqlite URLs are shown. Every other database URL is `redacted`. The JWT secret is only `hasJwtSecret`. Do not log session tokens, password hashes, or the raw secret next to this report.

`authvora features list` does not need a database. `features enable` and `features disable` are not implemented yet.
