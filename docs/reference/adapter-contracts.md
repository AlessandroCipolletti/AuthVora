# Adapter contracts

AuthVora calls the host. The host does not pass a browser-supplied user id or tenant id into AuthVora as proof of identity. The session, the API key, or the MCP access token is the proof. Product checks stay in hooks.

## HTTP

`createAuthvoraHandler({ authvora, basePath?, csrf?, secure?, trustProxy? })` from `authvora/http` is `(request: Request) => Promise<Response>`.

The handler reads `Authorization`, cookies, `X-Authvora-CSRF`, `User-Agent`, `X-Authvora-Session-Label`, and `X-Authvora-Tenant-Id`. It reads the first `X-Forwarded-For` entry only when `trustProxy` is true (default false). Overwrite that header at the edge before enabling it. The email abuse counter does not depend on the header. Cookie and `both` mutations need the CSRF header. Bearer requests do not. Do not reflect an arbitrary `Origin` on credentialed responses.

Routes are listed in [REST API](rest-api.md). Import is not an HTTP route.

## Mail

`sendMail(message)` receives `{ type, to, locale, data }`. `type` is `email_verification`, `email_verified`, `password_reset`, `email_otp`, or `tenant_invite`. `data.token` is the secret for the types that have one. Deliver it, then drop it. Do not log it.

A throw while a verification or reset token is being stored rolls that write back. The confirmed notice runs after commit.

`AUTHVORA_LOG_AUTH_EMAILS_TO_CONSOLE` prints those tokens. Production rejects it. The CLI process has no `sendMail` hook, so doctor warns `MAIL_ADAPTER_MISSING` there.

## Hooks

| Hook | Contract |
| --- | --- |
| `enrichSession` | Return extra JSON fields. `accessToken`, `refreshToken`, `user`, and `sessionId` stay canonical |
| `onSessionIssued` | Called with the response the caller receives |
| `onUserCreated` | `{ user }` after signup commits |
| `onEvent` | Versioned event. See [Events](events.md). Import does not emit events |
| `onTenantCreated` | After a tenant commit |
| `onInviteAccepted` | After a membership is created from an invite |
| `onMemberRemoved` | After a member row is deleted |
| `onFounderTransferred` | After the founder changes. AuthVora does not call Payvora |
| `onUserDeleted` | `{ user, mode }` with `soft` or `hard`. Cancel billing here |
| `canInviteMembers` | Return `true` to allow it. The third argument is `{ action: 'invite' \| 'accept', inviteId? }`. `accept` runs while the invite is still pending. `false` on accept revokes it |
| `resolveActiveTenant` | Return a tenant id or `null` |
| `captchaVerify` | Return `false` for `INVALID_INPUT`. AuthVora ships no CAPTCHA vendor |
| `beforeMcpAuthorizeContinue` | Return an allowlisted redirect or continue. The product gate stays here |

Keep hooks from calling back into AuthVora on the same call stack.

## Payvora and Filevora

`toPayvoraAuthenticate({ user, tenantId, role, isFounder })` returns `{ accountId, isOwner, isAdmin }`. It is not a Payvora client. The host passes the AuthVora user id and tenant id into Filevora's authenticate callback. Do not take those ids from a browser body. Do not share JWT secrets or webhook secrets across the packages.
