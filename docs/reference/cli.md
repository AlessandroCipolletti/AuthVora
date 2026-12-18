# CLI

`authvora` reads `AUTHVORA_*` from the environment. `--features` replaces `AUTHVORA_FEATURES` for that command. Output is JSON except `--help`. `--help` prints `AUTHVORA_VERSION`. `--json` is accepted and does not change the shape.

```text
authvora inspect|init|doctor|manifest|features list|features enable|features disable|migrate|migrate status|import users|import tenants|import members|webhooks deliver
```

| Command | What it does |
| --- | --- |
| `inspect --json` | Package manager, framework (`nest`, `next`, `express`, `fastify`, `hono`, or `node`), and whether `authvora`, `payvora`, and `filevora` are dependencies. Reports whether `.env` and `.env.authvora.example` exist and whether `AUTHVORA_DATABASE_URL` is set. Does not print the URL or any other secret. Does not write files |
| `init` | Dry-run file plan. Same as `--dry-run` |
| `init --dry-run` | Prints `authvora.host.example.ts`, `.env.authvora.example`, and `README.authvora.md`. Writes nothing |
| `init --apply` | Writes those files when they are missing. Existing files are left unchanged |
| `init --apply --force` | Overwrites those three files |
| `init --recipe node\|express\|nest\|next` | Chooses the comment in the host example. Nest wins when both Nest and Next are installed and `--recipe` is omitted |
| `init --features <ids>` | Puts those ids in `.env.authvora.example`. An unknown id fails the same way startup does |
| `init --cwd <dir>` | Inspects and writes in that directory |
| `doctor --json` | Database, migrations, JWT secret, login methods against features and credentials, mail adapter, WebAuthn, TOTP pepper, login abuse, MCP public base, and webhook encryption key. Exit 1 when `ok` is false. Warnings stay `ok`. See [Doctor](../agents/doctor.md) |
| `manifest --json` | `capabilities.json` |
| `features list` | Registry JSON: core, every feature, presets, and unsupported ids. No database |
| `features list --json` | Same document |
| `features enable <ids> --plan` | Tables that are missing, routes, events, config keys, env keys, and the `AUTHVORA_FEATURES` line. Does not migrate. This is the default when `--apply` is omitted. `--features` is the current selection, not extra ids to enable |
| `features enable <ids> --apply` | Migrates those features and any `requires` dependencies, then prints the `AUTHVORA_FEATURES` line. A second apply changes nothing |
| `features disable <id> --plan` | Says whether another enabled feature still requires this id. Does not change the database. This is the only disable mode |
| `features disable <id> --apply` | Rejected. Disable does not change the database and does not drop tables. Remove the id from `AUTHVORA_FEATURES` when `blocked` is false |
| `migrate` | Apply one baseline per enabled feature, including core. Importing the package does not migrate |
| `migrate status` | Report each feature baseline. Exit 0 when some are pending |
| `import users --file <path>` | Upsert users from JSON or NDJSON. Preserves ids and bcrypt or Argon2id hashes. Does not migrate and does not create sessions. OAuth identities need an oauth feature |
| `import tenants --file <path>` | Upsert tenants. Requires `tenancy`. The founder user must already exist |
| `import members --file <path>` | Upsert memberships on `(tenantId, userId)`. Requires `tenancy`. Run users and tenants first |
| `webhooks deliver` | Send due signed deliveries. Requires `webhooks` and `AUTHVORA_WEBHOOK_ENCRYPTION_KEY` |

`features enable tenant-api-keys` also plans `tenancy`, because that feature requires it. `core` is always on and is not an enable or disable id. `oauth-discord` and `saml-sso` are rejected. `email-change` is a feature id.

The CLI process has no `sendMail` hook. `doctor` then warns `MAIL_ADAPTER_MISSING` when email verification, password reset, or email OTP is enabled. Pass `sendMail` in the host process. `auth.doctor()` there reports `MAIL_ADAPTER_READY`.

Doctor JSON comes from `redactConfig`. SQLite file URLs are shown. A postgres or mysql URL is `redacted`, including when the database name ends in `.sqlite`. A URL with a user, a password query, or any other non-sqlite scheme is `redacted`. The JWT secret, TOTP pepper, and webhook encryption key are booleans (`hasJwtSecret`, `hasTotpPepper`, `hasWebhookEncryptionKey`). `jwtAlg` and `jwtKid` are included. A PEM is not. OAuth client secrets and the Apple private key are omitted. The sample `AUTHVORA_JWT_SECRET` written by `init` is a weak secret. Production doctor fails until it is replaced.

## Exit codes

- `0`: The command succeeded. `doctor` exits 0 when every failing check is a warning.
- `1`: Unknown command, invalid flags, a rejected import file, or `doctor` with `ok: false`. The body is `{ code, message }` or a doctor report. Import success is `{ kind, read, created, updated }` and does not include hashes or tokens.

## Examples

Runnable mounts live in `examples/node-sqlite`, `examples/express-minimal`, `examples/nestjs-minimal`, and `examples/next-app-router`. `pnpm typecheck` typechecks them. Each README covers env, mount, migrate, and doctor.
