# ADR 0003: Tenant naming

## Status

Accepted. Date: 2026-12-12.

## Context

Hosts label the same billing subject as a workspace, an organization, a team, or a project. AuthVora needs one internal noun so tables, APIs, events, and docs do not fork. Payvora already uses `accountId` for the billed subject. Filevora uses `tenantId` for the file owner. The host maps those ids. AuthVora must not invent a second name for the same row.

## Decision

1. The internal noun is **tenant**. Tables, types, routes, events, and error codes say tenant (`authvora_tenants`, `tenantId`, `TENANT_NOT_FOUND`).
2. Host user interfaces may say workspace, organization, team, or another product word. That label is host copy. It is not an AuthVora API alias and not a second table.
3. A tenant has `founderUserId` and members with role `owner` or `member`. The founder remains the owner for access summaries even if a membership row lags.
4. Personal tenant on signup defaults to on (`createPersonalTenantOnSignup: true`). The host may disable it.
5. The active tenant is the optional `tid` claim on the access token, or the `X-Authvora-Tenant-Id` header when the host keeps an "active workspace" concept. The header never grants membership. AuthVora checks membership before use.
6. The documented Payvora mapping is `accountId = tenantId` (one-to-one). The host performs that mapping. See [ADR 0002](0002-scope-split.md).
7. `transferFounder` changes `founderUserId` and membership inside AuthVora. It does not call Payvora.

## Consequences

- Import ([ADR 0013](0013-import-uuids.md)) preserves the host's existing workspace or organization UUIDs as `authvora_tenants.id` so product foreign keys stay valid.
- Docs say "tenant" in AuthVora APIs and mention that hosts may label it workspace or organization in their UI.
- Do not add `workspaceId` or `orgId` as public AuthVora fields.
