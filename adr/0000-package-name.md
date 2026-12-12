# ADR 0000: Package name

## Status

Accepted. Date: 2026-12-12.

## Context

AuthVora is a public, self-hosted identity and tenancy SDK. The repository needs one product name and one npm package name before any runtime is implemented. The name must not imply an AuthVora account, a hosted API, or a required cloud.

## Decision

1. The product name is **AuthVora**.
2. The published npm package name is unscoped **`authvora`**.
3. The CLI binary is `authvora`.
4. Public imports are `authvora/server`, `authvora/http`, `authvora/types`, `authvora/testing`, `authvora/manifest`, and `authvora/mcp`. See [ADR 0001](0001-package-layout.md).
5. Environment variables use the prefix `AUTHVORA_*`. Host-owned secrets may be passed in config. They are not a second public prefix.
6. Publishing is a maintainer action. Agents do not publish and do not read or write `.env.release.local`.

## Consequences

- `packages/authvora/package.json` is the only publishable package. Its `name` is `authvora`.
- Docs, skills, and examples use AuthVora for the product and `authvora` for the package, CLI, and imports.
- The package description states that no AuthVora account is required. `hostedControlPlane` stays unsupported. See [ADR 0009](0009-no-ui-no-hosted-control-plane.md).
