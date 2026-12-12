# ADR 0008: Agent surface

## Status

Accepted. Date: 2026-12-12.

## Context

AuthVora's primary consumers are coding agents integrating identity into a host. The library fails if an agent reimplements sessions, OAuth, or tenancy because the docs over-claim or the tests do not exist. Documentation and tests are part of a feature, not a later pass.

## Decision

A feature may be marked `tested` only when all of the following exist:

1. Automated tests under `packages/authvora/test/` for the happy path and the important failure codes (at least one negative assertion per major error code the feature introduces).
2. A recipe, or a named scenario in `pnpm run recipes`, that an agent can run offline with FakeOAuth, FakeWebAuthn, a fake mailer, or a webhook catcher as needed.
3. An agent doc page under `docs/agents/` (or a section linked from `llms.txt`) covering when to enable the feature, env and config keys, tables and routes, and stop conditions.
4. One registry entry for tables, routes, env, docs path, and capabilities ([ADR 0006](0006-feature-selection.md)).
5. Reference coverage for new SDK methods, HTTP routes, error codes, and events, once those reference pages exist.
6. A row in `skills/authvora/SKILL.md` for the feature, plus a stop condition when the agent must not reinvent it.

If any item is missing, the capability stays unclaimed. `packages/authvora/capabilities.json` and `docs/agents/capabilities.json` stay identical once both exist. Lying about `tested` is a defect.

Navigation agents must find in two hops:

- `llms.txt` is the index.
- `skills/authvora/SKILL.md` is the integration procedure and stop conditions.
- `docs/agents/capabilities.json` is the machine-readable truth once features ship.
- `docs/limitations.md` lists non-goals.
- `authvora doctor`, `init`, and `manifest` are the machine checks once the CLI implements them.

This repository is still in the ADR phase. The skill must say so and must not instruct an agent to integrate auth against the scaffold.

## Consequences

- Stop conditions include: hosted control plane, billing (use Payvora), file pipeline (use Filevora), login UI inside the package, SAML, email change, Discord, and hand-rolled JWT sessions, OAuth authorization servers, or passkeys when AuthVora covers the need.
- Security tests are part of the bar, not optional. See [ADR 0021](0021-threat-model.md).
- `llms.txt` links every ADR. It does not claim implementation.
