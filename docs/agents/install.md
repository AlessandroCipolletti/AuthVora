# Install

AuthVora is an ESM package for Node `>=22.13`. The package name is `authvora`. There is no AuthVora account.

```bash
pnpm add authvora
authvora init --dry-run
authvora migrate
authvora doctor --json
```

The published tarball also contains `README.md` (the feature catalog), `llms.txt`, `capabilities.json`, and `authvora.integration.json`. The pages under `docs/agents/` stay in the repository. `authvora features list` prints tables, routes, events, and env keys. `authvora manifest --json` prints the tested ids.

The host project's env file holds the AuthVora variables. The catalog is [.env.example](../../.env.example). AuthVora does not load it. `authvora init --apply` writes a short `.env.authvora.example` in the host directory. The repository catalog lists every supported key.

Imports:

- `authvora/server`
- `authvora/http`
- `authvora/types`
- `authvora/testing`
- `authvora/manifest`
- `authvora/mcp`

Set `AUTHVORA_DATABASE_URL` to `sqlite:`, `postgres:` / `postgresql:`, or `mysql:` / `mariadb:`. Optional drivers are `better-sqlite3`, `pg`, and `mysql2`. SQLite falls back to `node:sqlite`. Install `@node-rs/argon2` when `AUTHVORA_PASSWORD_HASH` is `argon2id`. `authvora migrate` creates `authvora_*` tables. Importing the package does not migrate.

Payvora and Filevora are separate packages. A host may install both. See [coexistence with Payvora](coexistence-payvora.md) and [coexistence with Filevora](coexistence-filevora.md).

Mount core auth from [host integration](host-integration.md). Existing user ids use [import](import.md).
