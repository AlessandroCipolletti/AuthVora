# Agents working in this repository

AuthVora is the public identity and tenancy SDK. Do not add a hosted control plane, AuthVora accounts, or a required cloud.

An agent integrating AuthVora into another application starts at [llms.txt](llms.txt), the feature catalog in [README.md](README.md), [skills/authvora/SKILL.md](skills/authvora/SKILL.md), and [docs/agents/host-integration.md](docs/agents/host-integration.md). The npm package ships `README.md`, `llms.txt`, `capabilities.json`, and `authvora.integration.json`. `authvora features list` prints routes and env keys. `authvora manifest --json` prints the tested ids. This file is for changing the SDK.

## Commands

From the repository root, with pnpm and Node `>=22.13`:

```bash
pnpm install
pnpm run ci
pnpm run verify
pnpm bench
node packages/authvora/bin/authvora.js --help
```

`pnpm run ci` typechecks the package, the package tests, and `examples/`, runs ESLint, checks branding, and runs `pnpm manifest:check`. It does not run tests. Husky pre-commit runs `pnpm run ci`. GitHub Actions runs the same script on every push and pull request to `main` or `master`. `manifest:check` fails when a `tested` feature has no allowlisted test file, when the two capability files differ, or when `llms.txt` drops a required agent page.

`pnpm run verify` runs `pnpm run ci`, the package tests, the release-script tests, and `pnpm run recipes`. Run verify before opening a pull request. The package tests include doctor and `authvora import`. The tests are TypeScript and run against `dist/`.

`pnpm bench` times signup, known-user login, unknown-email login, refresh, and `verifyAccess` at bcrypt cost 12. It ignores `AUTHVORA_*` from the environment for that run. Results and the method are in [docs/performance.md](docs/performance.md). A thrown scenario fails the command. A slow machine does not. The monthly workflow runs it. Pull-request CI does not.

`pnpm run recipes` runs `password-signup-login`, `verify-and-login`, `request-reset`, `email-change`, `login-methods`, `fake-google-login`, `fake-facebook-login`, `fake-github-login`, `fake-apple-login`, `passkey-login`, `totp-enroll-and-verify`, `email-otp-login`, `invite-member`, `api-key-and-export`, `admin-search`, `lockout-and-recover`, `cookie-csrf`, `mcp-loopback`, `webhook-delivery`, and `import-existing`. `admin-search` uses a temporary SQLite file so the host can set `is_admin`. `webhook-delivery` listens on loopback. The others use in-memory SQLite. Optional database drivers are `better-sqlite3`, `pg`, and `mysql2`. SQLite falls back to `node:sqlite` when `better-sqlite3` cannot be loaded. `@node-rs/argon2` is optional and is required only for Argon2id.

## Layout

- `packages/authvora` is the only package. Public imports are `authvora/server`, `authvora/http`, `authvora/types`, `authvora/testing`, `authvora/manifest`, and `authvora/mcp`.
- `authvora inspect`, `init --dry-run` / `init --apply`, `doctor --json`, `manifest --json`, `features list|enable|disable`, `migrate`, `import users|tenants|members --file`, and `webhooks deliver` are the agent setup path. `import` preserves ids and bcrypt or Argon2id hashes. It does not migrate and it does not import sessions. Importing the package also does not migrate. `init --apply` does not overwrite files unless `--force` is set. `--features` replaces `AUTHVORA_FEATURES` for that command. `features disable --apply` is rejected and does not drop tables. Examples under `examples/node-sqlite`, `examples/express-minimal`, `examples/nestjs-minimal`, and `examples/next-app-router` each document env, mount, migrate, and doctor.
- `createAuthvora({ storage: { databaseUrl }, features, autoMigrate: false })` opens the database and returns `migrate`, `doctor`, `features`, `users`, `sessions`, `email`, `password`, `loginMethods`, `oauth`, `passkeys`, `totp`, `emailOtp`, `tenants`, `apiKeys`, `admin`, `mcp`, and `webhooks`. `createAuthvoraHandler` mounts signup, login, logout, refresh, verify, `PATCH /v1/me`, session list and revoke, `GET /v1/login-methods`, the OAuth routes, passkey routes, TOTP routes, email OTP routes, tenant routes, and, when those features are enabled, email confirm/resend, password reset, email change, tenant API key rotate, `GET /v1/me/export`, admin user search, the MCP OAuth routes, and the webhook admin routes. `authvora webhooks deliver` sends due deliveries. `authvora/mcp` exports PKCE and authorize URL helpers. Importing this package does not migrate. `autoMigrate` defaults to false. `auth.import` upserts users, tenants, and members.
- `packages/authvora/capabilities.json` marks `core`, `email-verification`, `password-reset`, `email-change`, `oauth-google`, `oauth-facebook`, `oauth-github`, `oauth-apple`, `passkeys`, `totp`, `email-otp`, `tenancy`, `tenant-api-keys`, `account-lifecycle`, `admin-users`, `login-abuse-protection`, `mcp-oauth`, and `webhooks` `tested` because their allowlisted tests exist. Do not mark another feature `tested` without that allowlist, docs, and a recipe. `docs/agents/capabilities.json` must stay identical.
- Architecture choices are accepted in `adr/` (0000–0026). The index is [llms.txt](llms.txt). Change a decision with a new ADR. Do not silently edit an accepted decision.

## Git and collaboration

- Direct pushes to `main` or `master` are for the repository owner only. Other contributors use pull requests.
- On GitHub, protect the default branch: require a pull request before merge and restrict who can push (owner only).

## Safety

- Never log secrets, session tokens, password material, OTP codes, TOTP secrets, recovery codes, or webhook signing secrets.
- Publishing is a maintainer action (`pnpm release`, `pnpm release rc`, or an explicit version such as `pnpm release 1.0.0-rc.1`; see [docs/releasing.md](docs/releasing.md)). Agents may run `pnpm release`, `pnpm release rc`, `pnpm release:dry`, or an explicit version only when the user explicitly asks for a release in the current request. Never run them otherwise. Agents must not read or write `.env.release.local` with tools. The release script may load that file.

## Milestones

Shipped behavior is listed in [CHANGELOG.md](CHANGELOG.md). Storage, migrate, the feature registry, password sessions, email verification, password reset, email change, Google, Facebook, GitHub, and Apple sign-in, passkeys, TOTP, email OTP, tenancy, tenant API keys, account lifecycle, admin user search, login abuse protection, MCP OAuth, and signed webhooks are in place. Publishing is a maintainer action (`pnpm release`, `pnpm release rc`, or an explicit version).
