# ADR 0007: Host hooks

## Status

Accepted. Date: 2026-12-12.

## Context

Rich hosts need mail delivery, product setup, plan gates, and analytics. Putting those inside AuthVora would couple the SDK to a mail vendor, to Payvora, and to one product's data model. Hooks keep that work in the host.

## Decision

Config callbacks:

| Hook | When | Host use |
| --- | --- | --- |
| `sendMail` | Verification, reset, confirmed, invite, email OTP, optional TOTP notices | Host mail vendor. Locale from `user.preferredLanguage` when known |
| `onUserCreated` | After signup | Analytics, host-side metadata |
| `onSessionIssued` / `enrichSession` | After login, signup, OAuth, confirm, OTP, or passkey | Add product fields, pick a preferred tenant |
| `onTenantCreated` | Personal tenant created | `payvora.accounts.ensure(tenantId)` in the host, default product records |
| `onInviteAccepted` | Membership added | Product ACL |
| `onMemberRemoved` | Membership deleted | Cleanup |
| `onFounderTransferred` | After `transferFounder` | Host may update Payvora. AuthVora does not |
| `onUserDeleted` | Soft or hard delete | Scrub host PII, cancel side effects |
| `canInviteMembers(tenantId, actor)` | Before invite | Plan gate or admin bypass |
| `resolveActiveTenant(user, preferredId)` | Login | Restore the host's active tenant |
| `beforeMcpAuthorizeContinue` | MCP authorize after a browser session | Extra redirect for a paywall or product gate |
| `mcpScopes` | Token issue | Map host product scopes |
| `onEvent(event)` | Every versioned event | Analytics or audit sink. Feeds the webhook outbox when `webhooks` is enabled |
| `captchaVerify` | Before signup, login, or OTP request, when configured | Host CAPTCHA vendor. AuthVora does not ship one |

Rules:

1. AuthVora does not import a mail provider. If a mail-sending feature is enabled, `sendMail` is required. `AUTHVORA_LOG_AUTH_EMAILS_TO_CONSOLE=true` is a development fallback only.
2. If `canInviteMembers` is omitted, owners may invite. Hosts that gate invites by plan must supply the callback.
3. The AuthVora session payload stays lean ([ADR 0004](0004-session-and-cookies.md)). Product fields are added only in `enrichSession` and are not stored as AuthVora columns.
4. `beforeMcpAuthorizeContinue` may return `{ redirect }`. The redirect target must be on the host allowlist ([ADR 0012](0012-csrf-and-auth-modes.md), [ADR 0019](0019-mcp-oauth.md)).
5. `onEvent` payloads use `schemaVersion: 1` ([ADR 0014](0014-events-and-webhooks.md)).

## Consequences

- Hooks are optional except where a feature needs them (`sendMail` for mail features). Omitting a hook skips that side effect. It does not invent a default vendor.
- Email verification lockout is a status helper the host mounts. AuthVora does not ship the host's route allowlist.
