# Tenancy

Feature `tenancy` is `tested`. Enable it with `features: ['tenancy']`. There is no `AUTHVORA_*` env key for this feature. The API noun is tenant. A host screen may say workspace or organization. Do not add a second organization table, and do not alias the HTTP paths.

`createPersonalTenantOnSignup` defaults to true. Set it to false to skip the personal tenant. That flag is config only.

## Personal tenant

Password signup, the first OAuth login, passkey registration that creates a user, and email OTP signup each create one tenant when the flag is on. The name is the trimmed first name, otherwise the email local-part, otherwise `Personal`, clipped to 80 characters. The user is the founder and an owner. `tenant.created` and `member.added` are stored in `authvora_audit_logs` and `authvora_tenant_member_audit`. `onTenantCreated` runs after commit.

A user who already has a membership or a founded tenant is not given another personal tenant.

## Session tenant

The access and refresh JWTs may include `tid`. They do not include the role. Session JSON includes `tenantId` and `role` (`owner` or `member`). The founder is `owner` even when the membership row says `member`.

`POST /v1/verify` reads optional `X-Authvora-Tenant-Id`. A known tenant the user cannot access is `TENANT_FORBIDDEN`. An unknown id is `TENANT_NOT_FOUND`. The header does not change the stored session. Refresh keeps `active_tenant_id` unless `resolveActiveTenant` returns a different accessible tenant.

`resolveActiveTenant(user, preferredId)` runs while the session is issued or refreshed. Return `null` to leave `tenantId` empty. Return a string to select that tenant when the user can access it. Return nothing to keep the default: the preferred id, otherwise the earliest membership, otherwise the earliest founded tenant. An inaccessible pick falls back the same way. Do not call AuthVora again from this hook.

A password login, `createSession`, and the first OAuth, passkey, or email OTP session pass no preferred id. Password signup passes the accepted invite's tenant when `inviteToken` is set. Refresh passes that session's active tenant. The choice is not reused for a later request.

## Members and invites

Without `canInviteMembers`, only an owner can invite. When the hook is set, only an exact `true` allows an invite, including for an owner. A member without the hook gets `TENANT_FORBIDDEN`.

Invites always start as `member`. Change the role with `PATCH /v1/tenants/:id/members/:userId` and `role` of `owner` or `member`. The founder stays an owner. An owner cannot be removed until the role is `member`. `DELETE` of an owner is `CANNOT_REMOVE_OWNER`.

The invite token is 32 bytes, returned once in the HTTP body. The database stores the SHA-256 hash. The lifetime is 48 hours. The same email can have one invite row per tenant. Resend rotates the hash and emits `invite.created` with `reason: 'resend'`. Revoke emits `invite.revoked`. Events and audit rows do not include the raw token.

`sendMail` is optional. When it is set, the message type is `tenant_invite` and `data` includes `token`, `expiresAt`, and `tenantName`. A throw rolls the invite back. When neither `sendMail` nor the console flag is set, the token is still returned once and nothing is written to the log.

`POST /v1/invites/:token/accept` needs an access token. The account email must match, compared case-insensitively after trimming. A mismatch is `INVITE_EMAIL_MISMATCH` and does not revoke the invite. Accept checks `canInviteMembers` again for the inviter, with `{ action: 'accept', inviteId }` while the invite is still pending. `false` revokes the invite and returns `INVITE_NOT_ALLOWED`. The accepted membership is inserted as `member`. `onInviteAccepted` runs after that commit, after the client queue releases, and before `acceptInvite` resolves. The hook may call `setRole`. `acceptInvite` reads access again after the hook, so the returned role includes that change. Invites are still stored as `member`.

`signupMode: 'inviteOnly'` with tenancy on requires `inviteToken` on password signup. A missing token is `SIGNUP_INVITE_ONLY`. OAuth, email OTP, and passkey signup stay `SIGNUP_INVITE_ONLY` and do not take an invite token. With tenancy off, any signup `inviteToken` is `FEATURE_DISABLED`, and invite-only signup stays `SIGNUP_INVITE_ONLY`.

## Founder

`POST /v1/tenants/:id/transfer-founder` with `{ userId }` moves `founderUserId`. Only the current founder can call it. The target must already be another member and becomes an owner. The previous founder stays in the tenant as an owner until someone demotes them. `onFounderTransferred` runs after commit. This method does not call Payvora. The host may update billing in that hook.

## Payvora

```ts
import { toPayvoraAuthenticate } from 'authvora/server'

const auth = toPayvoraAuthenticate({ user, tenantId, role, isFounder })
// { accountId: tenantId, isOwner, isAdmin }
```

`accountId` is the tenant id. `isOwner` is true when `role` is `owner` or `isFounder` is true. `isAdmin` is `user.isAdmin` only. AuthVora does not import Payvora. See [Coexistence with Payvora](coexistence-payvora.md).

## HTTP

Cookie and `both` mutations require `X-Authvora-CSRF`. `GET` does not. The feature off response is `FEATURE_DISABLED` (404).

| Method | Path | Success |
| --- | --- | --- |
| `GET` | `/v1/tenants` | 200 `{ tenants }` |
| `POST` | `/v1/tenants` | 201 `{ tenant }`. Body `{ name }` |
| `GET` | `/v1/tenants/:id` | 200 `{ tenant, role, isFounder, canInviteMembers }` |
| `PATCH` | `/v1/tenants/:id` | 200 same shape. Body `{ name }` |
| `GET` | `/v1/tenants/:id/members` | 200 `{ members, invites }` |
| `PATCH` | `/v1/tenants/:id/members/:userId` | 200 `{ member }` |
| `DELETE` | `/v1/tenants/:id/members/:userId` | 200 `{ ok: true }` |
| `POST` | `/v1/tenants/:id/invites` | 201 `{ invite, token }` |
| `POST` | `/v1/tenants/:id/invites/:inviteId/resend` | 200 `{ invite, token }` |
| `POST` | `/v1/tenants/:id/invites/:inviteId/revoke` | 200 `{ ok: true }` |
| `POST` | `/v1/invites/:token/accept` | 200 tenant access |
| `POST` | `/v1/tenants/:id/transfer-founder` | 200 tenant access |

## Hooks

| Hook | When |
| --- | --- |
| `onTenantCreated` | After a tenant commit |
| `onInviteAccepted` | After a new membership from an invite |
| `onMemberRemoved` | After a member row is deleted |
| `onFounderTransferred` | After founder changes |
| `canInviteMembers` | Before an invite is stored (`action: 'invite'`), and again on accept (`action: 'accept'`, with `inviteId`) while that invite is still pending |
| `resolveActiveTenant` | While a session is issued or refreshed |

## Stop

- Do not create host organization or workspace tables. Use these tenants.
- Do not log invite tokens. Do not put them on events.
- Do not put the role in the JWT.
- Do not call Payvora from `transferFounder`.
- `onInviteAccepted` may call back into AuthVora, including `setRole`. Do not call back from `sendMail` or from the other hooks. Those still run inside the client queue.
