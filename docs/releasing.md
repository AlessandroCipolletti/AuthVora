# Releasing

AuthVora is not published. The package version is `0.0.0`. There is no `pnpm release` script in this repository.

Publishing `authvora` to npm is a maintainer action. Agents must not publish, must not run `npm publish`, and must not read or write `.env.release.local`.

Before a maintainer publishes later:

1. `pnpm run ci` is green. That is typecheck, ESLint, package tests, the branding check, `pnpm manifest:check`, and `pnpm run recipes`.
2. `CHANGELOG.md` has an `Unreleased` entry that describes the version. Do not invent a version heading until the maintainer cuts the release.
3. The release follows [stability](stability.md) and [ADR 0010](../adr/0010-stability-semver.md).

CI does not publish. A green `pnpm run ci` is not a release.
