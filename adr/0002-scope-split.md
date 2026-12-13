# ADR 0002: Scope split

## Status

Accepted. Date: 2026-12-12.

## Context

Identity, product behavior, and billing are easy to collapse into one library. AuthVora exists so hosts do not reimplement users, sessions, and tenancy, and so billing and file pipelines stay in their own SDKs. AuthVora, Payvora, and Filevora may be installed in one process. They must not import each other.

## Decision

Three layers, with no cross-imports:

1. **AuthVora** answers: user U, tenant T, role `owner` or `member`, platform admin or not, session valid or not, API key to tenant, MCP tokens, and which login methods are enabled.
2. **The host** answers: product behavior, Payvora `accountId` equal to tenant T when billing is used, entitlements (`canInvite`, product gates), trial anti-abuse beyond AuthVora's login counters, post-signup product setup, and MCP continue interruptions such as a paywall.
3. **Payvora** answers: plan, subscription, credits, and trial for that `accountId`. Filevora answers file storage and processing. Neither answers identity.

Further rules:

- AuthVora never imports Payvora. Payvora never imports AuthVora. Filevora is the same: coexistence docs only.
- AuthVora never computes tax, creates Checkout sessions, grants credits, or stores files.
- The documented billing bridge is a pure function, `toPayvoraAuthenticate({ user, tenantId, role, isFounder })`, returning `{ accountId: tenantId, isOwner, isAdmin }`. `accountId` is `tenantId`. `isOwner` is true when `role` is `owner` or `isFounder` is true. `isAdmin` is `user.isAdmin`. The recommended mapping is one tenant to one Payvora account. The host calls Payvora. AuthVora does not.
- `tenants.transferFounder` updates AuthVora membership and `founderUserId` only. It does not call Payvora. The host may react in `onFounderTransferred`.
- Product fields (billing funnel, analytics, folders, workflows) stay on host tables or in host hooks. They are not columns on `authvora_users`.
- A host may share one database URL. Each SDK migrates only its own prefix: `authvora_*`, `payvora_*`, `filevora_*`.

## Consequences

- Coexistence is documented in [docs/agents/coexistence-payvora.md](../docs/agents/coexistence-payvora.md) and [docs/agents/coexistence-filevora.md](../docs/agents/coexistence-filevora.md). Those pages do not add a dependency.
- If a request is billing, point the host at Payvora. If a request is a file pipeline, point the host at Filevora. Do not grow AuthVora to cover either.
- Seat counts, plan gates, and checkout stay host responsibilities. AuthVora exposes hooks ([ADR 0007](0007-host-hooks.md)) so the host can enforce them.
