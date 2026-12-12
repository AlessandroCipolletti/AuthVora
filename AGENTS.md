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

`pnpm run recipes` is a stub. Optional database drivers are not declared yet.

## Layout

- `packages/authvora` is the only package. Public imports are `authvora/server`, `authvora/http`, `authvora/types`, `authvora/testing`, `authvora/manifest`, and `authvora/mcp`.
- Those exports are scaffolds. `createAuthvora` throws `NOT_IMPLEMENTED`.
- `packages/authvora/capabilities.json` is `{ "version": 1, "features": [] }`. Do not claim a feature tested until a test covers it.
- Architecture choices will live in `adr/`. Change a decision with a new ADR.

## Safety

- Never log secrets, session tokens, or password material.
- Publishing is a maintainer action. Agents must not publish, and must not read or write `.env.release.local`.

## Milestones

Shipped behavior is listed in [CHANGELOG.md](CHANGELOG.md). This repository is a scaffold. Auth, sessions, tenancy, and migrations are not implemented.
