# ADR 0001: Package layout

## Status

Accepted. Date: 2026-12-12.

## Context

Hosts and coding agents need a small, stable import surface. Framework adapters and login screens would multiply packages and pull UI into a library that must stay headless. Sibling SDKs Payvora and Filevora publish one package each and keep framework wiring in examples.

## Decision

1. `packages/authvora` is the only package in this repository.
2. Public exports, and only these, are:
   - `authvora/server` — `createAuthvora` and in-process APIs
   - `authvora/http` — `createAuthvoraHandler`
   - `authvora/types` — shared types and the pure helper `toPayvoraAuthenticate`
   - `authvora/testing` — zero-infrastructure fakes (temporary SQLite, FakeOAuth, FakeWebAuthn, fake mailer)
   - `authvora/manifest` — capability manifest reader
   - `authvora/mcp` — MCP OAuth authorization-server helpers for feature `mcp-oauth` ([ADR 0019](0019-mcp-oauth.md))
3. Do not publish framework subpath packages (`authvora/express`, `authvora/next`, and similar). Examples under `examples/` show host wiring only.
4. Do not publish UI packages or React, Vue, or other component entries. See [ADR 0009](0009-no-ui-no-hosted-control-plane.md).
5. Engine floor is Node.js `>=22.13`. The package is ESM (`"type": "module"`) with the same build emitting types and JavaScript for each public export.
6. Server secrets stay out of `authvora/mcp` tool descriptions and out of `authvora/manifest` output.
7. The CLI lives at `packages/authvora/bin/authvora.js`.

## Consequences

- A host that wants Express, NestJS, or Next.js mounts `createAuthvoraHandler` itself. Recipes document that wiring. They are not a second published API.
- Until those APIs exist, the scaffold throws `NOT_IMPLEMENTED`. `authvora/server` exports `createAuthvora`. `authvora/http` exports `createAuthvoraHandler`. `authvora/mcp` exports the placeholder `createMcpServer` (not a second stable name; [ADR 0019](0019-mcp-oauth.md) names the helpers). `authvora/types` exports `AUTHVORA_TYPES_VERSION` only until `toPayvoraAuthenticate` lands with the server API. That helper stays a pure function and does not import Payvora.
- Adding a public export, a table, a route, a webhook, a task, a config key, or an env key happens in the feature registry ([ADR 0006](0006-feature-selection.md)), not in a second list.
- Internal modules under `src/` are not a support surface. See [ADR 0010](0010-stability-semver.md).
