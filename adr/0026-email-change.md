# ADR 0026: Email change

## Status

Accepted. Date: 2026-12-18.

## Context

[ADR 0006](0006-feature-selection.md) names `email-change` as unsupported in v1. Email stayed immutable after signup, and `PATCH /v1/me` rejected an `email` field without pointing at a real flow. A host that needs a new login address should not hand-roll that write. Discord and SAML stay unsupported. [ADR 0008](0008-agent-surface.md) stays as written. This decision is the stop condition for email change: do not hand-roll it.

## Decision

1. `email-change` is a selectable feature. The current email remains the login identifier until confirm succeeds. A pending change does not affect login, OAuth subject linking, or invites.
2. `PATCH /v1/me` never writes `email`. When the feature is on, a body that contains `email` is `INVALID_INPUT` and names `POST /v1/email/change` and `POST /v1/email/change/confirm`. When it is off, that body is `FEATURE_DISABLED`.
3. Confirm is the only write of `authvora_users.email`. It sets `emailVerifiedAt`, clears any email-verification token on that user, deletes the pending row, and revokes every session. The user signs in with the new address.
4. The confirmation token goes only to the new address. A second mail to the current address carries no token and no link. Both require host `sendMail`. Production rejects `AUTHVORA_LOG_AUTH_EMAILS_TO_CONSOLE`, the same ban as email verification.
5. If the account has a password, the request must include `currentPassword`. Passkey-only and OAuth-only accounts may start a change from a live session. The notice to the current address is the control for those accounts.
6. One pending change per user. A new request replaces it. The default lifetime is 24 hours. The resend cooldown is 60 seconds. The token is stored as SHA-256 and is single use.
7. An authenticated caller gets `EMAIL_IN_USE` when the new address belongs to someone else, and `INVALID_INPUT` when it is the current address. There is no anonymous request.
8. When `login-abuse-protection` is on, a request and a bad confirm count as `email_change`. When it is off, the cooldown on the pending row still applies.
9. OAuth provider and subject are unchanged. A later provider login still links by subject. The provider may keep showing the old address.

## Consequences

- `authvora migrate` creates `authvora_email_changes` only when the feature is enabled. Disabling the feature does not drop the table.
- Events are `email.change_requested` and `email.changed`. The requested event does not include the token. The changed event carries the user id and the new email.
- Config keys are `emailChange.ttlHours` and `emailChange.resendCooldownSeconds`. There is no new environment key.
- A public key, a pending row, or a mail notice is not authorization. Confirm still loads the user. A disabled, deleted, or blacklisted account does not move.
