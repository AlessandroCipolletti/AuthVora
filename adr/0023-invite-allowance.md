# ADR 0023: Invite allowance distinguishes accept

## Status

Accepted. Date: 2026-12-15. Extends [ADR 0007](0007-host-hooks.md).

## Context

`canInviteMembers` runs before a new invite is stored and again when that invite is accepted. A host that counts a pending invite as a seat cannot use one comparison for both calls. A new invite at the cap must be refused. Accepting an invite that is already counted replaces that pending invite with a member, so the count does not rise. That accept must succeed when the result is still within the cap. AuthVora still revokes the invite when the hook returns false.

## Decision

1. The hook may take a third argument, `{ action: 'invite' | 'accept', inviteId?: string }`.
2. `invite` is a new invite. The same action is used when `GET /v1/tenants/:id` asks whether a new invite is allowed, and when an invite is resent.
3. `accept` includes `inviteId` and runs while that invite is still pending.
4. Hosts that ignore the argument keep the previous single check.

## Consequences

- A false result on accept still revokes the invite and returns `INVITE_NOT_ALLOWED`.
- The argument is optional. Existing hooks that only use the tenant and the actor still typecheck.
