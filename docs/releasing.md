# Releasing to npm

One command publishes a new version of `authvora` (the only published package, `packages/authvora`). Run it from the repo root, by a maintainer, on `master`. Never from a pull request. Agents may run `pnpm release`, `pnpm release rc`, `pnpm release:dry`, or an explicit version only when the user explicitly asks for a release in the current request. Agents must not read or write `.env.release.local`. The release script may load that file.

```bash
pnpm release:dry patch          # every step except bump, commit, tag, push, publish
pnpm release patch              # 0.0.0 -> 0.0.1
pnpm release minor              # 0.0.1 -> 0.1.0
pnpm release major              # 0.1.0 -> 1.0.0
pnpm release prerelease         # 0.0.0 -> 0.0.1-beta.0, then beta.1, ... published with --tag next
pnpm release rc                 # 0.0.0 -> 0.0.1-rc.0, then rc.1, ... published with --tag next
pnpm release 1.0.0-rc.1         # explicit version, including the first release candidate
```

An explicit version must parse as `X.Y.Z`, `X.Y.Z-beta.N`, or `X.Y.Z-rc.N` and must not be lower than the current one. The version in `packages/authvora/package.json` today is `0.0.0`. The first publish uses an explicit version, for example `pnpm release 1.0.0-rc.1`.

`prerelease` and `rc` increment when the current version already uses that id. Otherwise they start at `.0`. From a stable version that is the next patch (`0.0.0` becomes `0.0.1-rc.0`). From the other prerelease id it stays on the same patch (`0.0.1-beta.2` becomes `0.0.1-rc.0`). `patch`, `minor`, or `major` from a prerelease drops the suffix and publishes the stable version (`1.0.0-rc.2` with `patch` becomes `1.0.0`).

## Before you run it

`pnpm run ci` must pass on this machine. The release runs it once. CI is typecheck, ESLint, the package tests, the release-script tests, the branding check, `pnpm manifest:check`, and recipes. There is no separate recipes command and no Docker step.

## What it does

1. Checks the git tree is clean, the branch is `master`, and `HEAD` equals `origin/master` (it fetches first). Push and wait for CI before releasing. A dry run uses the same git checks.
2. Loads the npm token and creates a temporary npmrc (see below). A dry run continues when no token is set.
3. Works out the new version, rewrites `CHANGELOG.md` in memory (and fails here if that is not safe), checks the git tag `vX.Y.Z` is free locally and on origin, and checks `authvora@X.Y.Z` is not on the registry.
4. Runs `pnpm run ci`. A failure stops the release before anything is bumped. If that command changes a tracked file, the release stops as well.
5. On a real release, bumps the published version, then builds with `pnpm build`. A dry run builds the current version and does not write those files. The version sites are `packages/authvora/package.json`, `AUTHVORA_VERSION` in `packages/authvora/src/version.ts`, and `package_version` in `authvora.integration.json` (root and `packages/authvora/`, kept identical). CLI `--help` and MCP authorization-server discovery read that constant. Both capability manifests keep schema `version: 1`. That number is not the package version.
6. Runs `npm pack --json --dry-run` and checks the file list. `LICENSE`, `README.md`, `llms.txt`, `authvora.integration.json`, `package.json`, `capabilities.json`, `bin/`, `dist/`, and `schemas/` must be there, and nothing else: no tests, no sources. The build copies `README.md`, `LICENSE`, `llms.txt`, and `authvora.integration.json` from the repository root into this package.
7. Updates `CHANGELOG.md` when the release is stable, commits `release: vX.Y.Z` (hooks are skipped because step 4 just ran the same checks), and tags `vX.Y.Z`.
8. Runs `npm publish --access public` in `packages/authvora`. A beta or release candidate adds `--tag next`, so `npm install authvora` keeps resolving to the latest stable version. `npm install authvora@next` installs the prerelease most recently published, whether it is a beta or an rc.
9. Pushes the commit and the tag to `origin` `master`.

If anything fails before the push, including the publish, the script deletes the local tag and resets `master` to where it started, and says so. If the publish succeeded but the push failed, it tells you to push by hand and not to rerun.

`pnpm release:dry` runs steps 1 to 6, then `npm publish --dry-run`. It does not write any file, commit, tag, push, or publish, and it does not need a token. It prints the version it would use. It publishes nothing even with a token present.

## CHANGELOG

Write new entries under `## Unreleased` at the top of `CHANGELOG.md`. A stable release renames that heading to `## X.Y.Z - YYYY-MM-DD` and leaves an empty `## Unreleased` above it. An empty `Unreleased` section fails the release. A beta or release candidate does not touch `CHANGELOG.md`; its entries move at the next stable release. If there is no `Unreleased` section and the top entry is not an undated heading for the version being released, the release stops with a message instead of guessing.

## The npm token

Create a **granular access token** at [npmjs.com](https://www.npmjs.com/) (Access Tokens) with **read and write** permission on the `authvora` package. For the very first publish the package does not exist yet, so give the token read and write on all packages, and narrow it afterwards. Set a short expiry.

Give the token to the script one of two ways:

- Export `NPM_TOKEN` in the shell.
- Copy `.env.release.local.example` to `.env.release.local` at the repo root and fill in `NPM_TOKEN=`. The file is gitignored. Keep it `chmod 600`; the script warns if other users can read it.

The environment wins over the file. The script never prints the token, never writes it into the repo or `~/.npmrc`, and scrubs it from all output. It passes it to npm through a temporary npmrc (directory mode 700, file mode 600, in the system temp dir, passed with `--userconfig`) that is deleted when the script ends, also on failure or Ctrl-C. Your own `~/.npmrc` is not read.

## Two-factor authentication

If the account requires 2FA for publishing, a granular token created with "bypass 2FA" needs nothing more. Otherwise npm answers with a one-time-password error. Rerun with a fresh code:

```bash
NPM_OTP=123456 pnpm release patch
```

The script passes it as `npm publish --otp`. Codes expire in about 30 seconds, so start the release shortly after reading the code; the checks take minutes, and a code that is too old makes the publish fail and the script roll back.

## Not covered

The script does not create a GitHub release and does not publish from CI. Trusted publishing (OIDC with provenance) is a possible later step; it needs a workflow file and a one-time setup on npmjs.com.
