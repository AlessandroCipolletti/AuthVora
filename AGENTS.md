# Agents working in this repository

AuthVora is the public identity and tenancy SDK. Do not add a hosted control plane, AuthVora accounts, or a required cloud.

This file is for changing the SDK. Host integration docs are not written yet. Start at [llms.txt](llms.txt).

## Commands

From the repository root, with pnpm and Node `>=22.13`:

```bash
pnpm install
pnpm run ci
node packages/authvora/bin/authvora.js --help
```

`pnpm run ci` typechecks, runs ESLint, runs the package tests, and checks branding. GitHub Actions runs the same command on every push and pull request to `main` or `master`.

`pnpm run recipes` is a stub. Optional database drivers are `better-sqlite3`, `pg`, and `mysql2`. SQLite falls back to `node:sqlite` when `better-sqlite3` cannot be loaded.

## Layout

- `packages/authvora` is the only package. Public imports are `authvora/server`, `authvora/http`, `authvora/types`, `authvora/testing`, `authvora/manifest`, and `authvora/mcp`.
- `createAuthvora({ storage: { databaseUrl }, features, autoMigrate: false })` opens the database and returns `migrate`, `doctor`, and `features`. User and session methods throw `NOT_IMPLEMENTED`. `createAuthvoraHandler` and `createMcpServer` still throw `NOT_IMPLEMENTED`. Do not migrate on import. `autoMigrate` defaults to false.
- `packages/authvora/capabilities.json` is `{ "version": 1, "features": [] }`. Do not claim a feature tested until a test covers it. The registry existing is not a `tested` claim.
- Architecture choices are accepted in `adr/` (0000–0021). The index is [llms.txt](llms.txt). Change a decision with a new ADR. Do not silently edit an accepted decision.

## Safety

- Never log secrets, session tokens, or password material.
- Publishing is a maintainer action. Agents must not publish, and must not read or write `.env.release.local`.

## Milestones

Shipped behavior is listed in [CHANGELOG.md](CHANGELOG.md). Storage, migrate, and the feature registry are in place. Signup, sessions, tenancy behavior, and optional-feature SQL are not implemented.
