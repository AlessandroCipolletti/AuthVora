# Stability

The public contract is [ADR 0010](../adr/0010-stability-semver.md). The package version today is `0.0.0` and is not on npm yet. Maintainers publish with [`pnpm release`](releasing.md). From the first `1.0.0`, semantic versioning covers:

- Public exports and their TypeScript types: `authvora/server`, `authvora/http`, `authvora/types`, `authvora/testing`, `authvora/manifest`, `authvora/mcp`
- HTTP routes, methods, and JSON shapes
- Error codes and HTTP statuses
- In-process events and webhook bodies at `schemaVersion: 1`
- `AUTHVORA_*` names and documented config fields
- CLI commands, flags, and JSON output
- The capability manifest schema
- Tables created by `authvora migrate` (forward-only, additive in a minor, safe to rerun)

Semantic versioning does not cover `src/` internals, human-readable log text, unsupported ids (`oauth-discord`, `email-change`, `saml-sso`), or the timings in [performance](performance.md). Those numbers are measurements, not a semver guarantee. bcrypt and Argon2id prefixes both keep verifying for the life of 1.x. The default password hash stays bcrypt. Changing that default would be a breaking change. Session tokens stay HS256 unless the host selects EdDSA. The claim set stays ids-only. Changing the default signing algorithm would be a breaking change.

A deprecated export, route, flag, or field keeps working for at least one minor release. `authvora doctor` warns. Removal waits for the next major.

Node.js `>=22.13` is the engine floor. Raising it is a major change.

No v1 feature is experimental. Unsupported work is listed in [limitations](limitations.md). Runtime and database support is in [compatibility](compatibility.md).

`0.x` may change behavior that an Accepted ADR does not lock. Changing an Accepted ADR requires a new ADR.
