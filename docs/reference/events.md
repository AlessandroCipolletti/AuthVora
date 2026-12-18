# Events

`onEvent` receives objects with `schemaVersion: 1`. Payloads carry ids and the event name. They do not carry tokens, password hashes, or the JWT secret. `authvora import` does not emit these events.

| Event | When | Extra fields |
| --- | --- | --- |
| `user.created` | Password, OAuth, passkey, or email OTP signup committed | `email` |
| `user.updated` | Profile committed | `fields` |
| `session.created` | Signup, login, OAuth exchange, email confirm, or `sessions.create` | `sessionId` |
| `session.refreshed` | Refresh rotated | `sessionId` |
| `session.revoked` | Logout, refresh reuse, revoke, password change, password reset, email change, disable, blacklist, or soft delete | `sessionId` when one session, `reason` |
| `password.changed` | Password change or a successful reset | — |
| `email.verified` | First successful email confirm | — |
| `email.change_requested` | A pending email change was stored | No token |
| `email.changed` | Confirm wrote the new address | `email` |
| `password.reset_requested` | A reset link was stored for an account | — |
| `oauth.linked` | An OAuth identity row was inserted | `provider` |
| `oauth.unlinked` | An OAuth identity row was removed | `provider` |
| `passkey.registered` | A passkey was stored | — |
| `passkey.authenticated` | A passkey ceremony succeeded | `reason: 'step_up'` when the caller already had a session |
| `passkey.removed` | A passkey was deleted | — |
| `totp.enrolled` | A TOTP secret became active | — |
| `totp.disabled` | TOTP and its recovery codes were removed | — |
| `mfa.challenged` | A primary login stopped for TOTP | `reason` is `enroll` or `verify` |
| `mfa.verified` | TOTP or a recovery code finished the challenge | — |
| `email_otp.requested` | A sign-in code was stored for an existing user | `email` |
| `email_otp.verified` | An email sign-in code was accepted | `email` |
| `tenant.created` | A tenant was committed | `tenantId` |
| `tenant.renamed` | The tenant name changed | `tenantId` |
| `tenant.founder_transferred` | `founderUserId` changed | `tenantId`, `targetUserId` |
| `member.added` | A membership row was inserted | `tenantId`, `targetUserId` |
| `member.removed` | A membership row was deleted | `tenantId`, `targetUserId` |
| `member.role_changed` | A member role changed | `tenantId`, `targetUserId` |
| `invite.created` | An invite hash was stored or rotated | `tenantId`, `inviteId`, `email`. `reason` is `resend` when the hash was rotated |
| `invite.accepted` | An invite was accepted | `tenantId`, `inviteId`, `email`, `targetUserId` |
| `invite.revoked` | An invite was revoked | `tenantId`, `inviteId`, `email` |
| `invite.expired` | A pending invite passed its 48-hour lifetime | `tenantId`, `inviteId`, `email` |
| `api_key.rotated` | A tenant key was created or replaced | `tenantId` |
| `user.disabled` | `users.disable` set the disabled flag | — |
| `user.soft_deleted` | `users.softDelete` set `deletedAt` | — |
| `user.hard_deleted` | `users.hardDelete` removed the AuthVora rows | — |
| `mcp.client_registered` | A dynamic MCP client was stored | `clientId`. `userId` is empty |
| `mcp.token_issued` | An MCP access token and refresh token were issued | `clientId`. `reason` is `authorization_code` or `refresh_token` |
| `mcp.token_revoked` | An MCP refresh family was revoked | `clientId`. `reason` is `revoke` or `refresh_reuse` |
| `webhook.delivered` | A signed POST returned 2xx and the outbox row was marked delivered | `endpointId`. In-process only |
| `webhook.failed` | A delivery became permanent | `endpointId`, `reason`. In-process only |

`reason` on `session.revoked` is `logout`, `refresh_reuse`, `revoke`, `revoke_all`, `revoke_others`, `password_changed`, `password_reset`, `disabled`, `blacklist`, or `soft_deleted`. `member.role_changed` may set `reason` to `founder_transfer`. Invite events may set `reason` to `resend` or `not_allowed`. `password.reset_requested` and `email.verified` are emitted only when those features are enabled. Tenancy events are emitted only when `tenancy` is enabled. `api_key.rotated` requires `tenant-api-keys`. The account events require `account-lifecycle`. `user.hard_deleted` is delivered to `onEvent` and is not stored in `authvora_audit_logs`. The payloads do not include verification tokens, reset tokens, email OTP codes, TOTP secrets, recovery codes, invite tokens, API key secrets, `mfaToken` values, MCP client secrets, authorization codes, refresh tokens, or MCP access tokens. MCP events require `mcp-oauth`. A primary login that still needs TOTP emits `mfa.challenged` and does not emit `session.created` until verify or enroll confirm.

`provider` is `google`, `facebook`, `github`, or `apple`. OAuth events do not include the provider subject or tokens.

The same facts are stored in `authvora_audit_logs`. Tenancy facts are also stored in `authvora_tenant_member_audit`. HTTP delivery is the `webhooks` feature. See [Webhooks](../agents/webhooks.md). `webhook.delivered` and `webhook.failed` are in-process only and are not POSTed. Unknown event names should be ignored by hosts. Removing a field requires a new `schemaVersion`.
