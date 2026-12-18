# ADR 0010: Stability and semver

## Status

Accepted. Date: 2026-12-12. This is the v1 policy draft. `docs/stability.md` becomes the canonical page when the 1.0 release docs are written. Until then this ADR is the contract implementers follow.

## Context

The package version today is `0.0.0`. Agents and hosts will treat public exports, routes, and error codes as stable once 1.0 ships. The boundary has to be chosen before those surfaces grow, including what is allowed to break in a patch.

## Decision

From the first `1.0.0` release, semantic versioning covers:

- Public package exports and their TypeScript types ([ADR 0001](0001-package-layout.md))
- HTTP routes, methods, and request and response shapes
- Error codes and their HTTP statuses
- In-process event and webhook contracts at `schemaVersion: 1` ([ADR 0014](0014-events-and-webhooks.md))
- `AUTHVORA_*` env names and documented config options
- CLI commands, flags, and `--json` output schemas
- The capability manifest schema
- The database schema created by `authvora migrate` (forward-only)

Semantic versioning does not cover:

- Internal modules under `src/`
- Table and index internals beyond the migration contract
- Human-readable log text
- Unsupported feature ids (`oauth-discord`, `saml-sso`). `email-change` is [ADR 0026](0026-email-change.md)

Deprecation in `1.x`:

1. A deprecated export, route, flag, or field keeps working for at least one minor release.
2. `authvora doctor` warns when it is used.
3. Removal waits for the next major release.

Migrations:

- Forward-only.
- Additive in minor releases.
- Safe to rerun (`authvora migrate`).
- Not run on import ([ADR 0006](0006-feature-selection.md)).

Node.js `>=22.13` is the engine floor. Raising it requires a major release.

`0.x` may still break undocumented scaffold behavior. It must not contradict an Accepted ADR without a new ADR.

## Consequences

- Changing an accepted decision requires a new ADR. Do not silently edit the decision section of an older ADR.
- A compatibility matrix (`docs/compatibility.md`) and `docs/stability.md` land with the release docs, and they cite this ADR.
- Experimental features are out of the 1.0 promise only if a later ADR marks them experimental. v1 features in [ADR 0006](0006-feature-selection.md) are intended to be stable once tested, not experimental.
