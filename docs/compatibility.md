# Compatibility

Runtimes and databases AuthVora supports. Feature test status is in [capabilities.json](agents/capabilities.json). `authvora manifest --json` prints that file.

## Runtime

- **Node:** `>=22.13`.
- **Module format:** ESM (`"type": "module"`). Public entry points are `authvora/server`, `authvora/http`, `authvora/types`, `authvora/testing`, `authvora/manifest`, and `authvora/mcp`.
- **UI:** AuthVora ships no React, Vue, or login pages. The host renders them.
- **Serverless:** `createAuthvora` and `createAuthvoraHandler` run in a Node server. There is no edge bundle and no required worker process. Webhook delivery is `authvora webhooks deliver` or the in-process poller. Redis is not required.

## Database

| URL | Driver | Notes |
| --- | --- | --- |
| `sqlite:` or `sqlite::memory:` | `better-sqlite3` when it loads, otherwise `node:sqlite` | File databases use WAL. `node:sqlite` warns `SQLITE_DRIVER_FALLBACK`. Memory is for tests |
| `postgres:` or `postgresql:` | optional `pg` | A missing driver fails `doctor` on the database check |
| `mysql:` or `mariadb:` | optional `mysql2` | Same as Postgres |

`authvora migrate` creates `authvora_*` tables only. It does not migrate on import. `autoMigrate` defaults to false.

SQLite is what CI always runs. Postgres and MySQL are supported when the optional driver is installed. Do not claim a dialect is covered by CI unless `capabilities.json` says so.

## HTTP hosts

AuthVora does not publish framework packages. The handler is `(request: Request) => Promise<Response>`.

| Host | Example |
| --- | --- |
| `node:http` | [examples/node-sqlite](../examples/node-sqlite/README.md) |
| Express | [examples/express-minimal](../examples/express-minimal/README.md) |
| Nest | [examples/nestjs-minimal](../examples/nestjs-minimal/README.md) |
| Next.js App Router | [examples/next-app-router](../examples/next-app-router/README.md) |

`authvora inspect` detects Nest, Next, Express, Fastify, and Hono from `package.json`. Fastify and Hono use the same Web Request handler. `authvora init --recipe` accepts `node`, `express`, `nest`, or `next`.

## Sibling packages

AuthVora does not depend on Payvora or Filevora. A host may install both. Table prefixes are `authvora_`, `payvora_`, and `filevora_`, so one database URL can hold all three. See [coexistence-payvora.md](agents/coexistence-payvora.md) and [coexistence-filevora.md](agents/coexistence-filevora.md).

`authvora inspect` reports `hasPayvora` and `hasFilevora` as booleans. It does not read secret values from those packages.
