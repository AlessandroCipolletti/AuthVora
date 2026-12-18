# Email change

Feature `email-change` is `tested`. Enable it with `features: ['email-change']` or `AUTHVORA_FEATURES`. `authvora migrate` creates `authvora_email_changes` only when the feature is on. Disabling the feature does not drop the table.

The current email stays the login identifier until confirm succeeds. A pending row does not change login, OAuth subject linking, or invites. `PATCH /v1/me` never writes `email`.

## Who can request

The caller needs a live access token. If the account has a password, the body must include `currentPassword`. A wrong password is `INVALID_CREDENTIALS` and does not store a pending row. An account with no password, such as passkey-only or OAuth-only, may start a change from that session. The notice to the current address is the control for those accounts.

The new address is `EMAIL_IN_USE` when it belongs to someone else, and `INVALID_INPUT` when it is the current address. There is no anonymous request.

One pending change per user. A later request replaces it after the cooldown. The default lifetime is 24 hours. The default cooldown is 60 seconds. The token is a SHA-256 hash and is single use.

When `login-abuse-protection` is on, a request and a bad confirm count as `email_change`. When it is off, the cooldown on the pending row still applies.

## Mail

`sendMail` is required unless `AUTHVORA_LOG_AUTH_EMAILS_TO_CONSOLE=true`. Production rejects that flag.

| `type` | `to` | `data` |
| --- | --- | --- |
| `email_change` | The new address | `token`, `expiresAt`, `firstName`, `lastName`. The host builds the link from `data.token` |
| `email_change_notice` | The current address | `newEmail`, `firstName`, `lastName`. No token and no link |

Do not log the token or the new address. The requested event does not include the token.

## Confirm

`email.confirmChange({ token })` does not need a session. Success is the only write of `authvora_users.email`. It sets `emailVerifiedAt`, clears any email-verification token on that user, deletes the pending row, and revokes every session. The user signs in with the new address. A disabled, deleted, or blacklisted account fails and the address stays.

OAuth provider and subject are unchanged. A later Google, Facebook, GitHub, or Apple login still links by subject. The provider may keep showing the old address.

If someone else takes the new address before confirm, confirm is `EMAIL_IN_USE` and the current address stays. Login with the current address keeps working until confirm.

`users.exportGdpr` includes `{ newEmail, expiresAt }` while a change is pending. It does not include the token.

## HTTP

| Method | Path | Auth | Body | Success |
| --- | --- | --- | --- | --- |
| `POST` | `/v1/email/change` | Access token | `{ email, currentPassword? }` | 200 `{ ok: true, retryAfterSeconds }` |
| `POST` | `/v1/email/change/confirm` | Public token | `{ token }` | 200 `{ ok: true }` |

Cookie mode requires `X-Authvora-CSRF`. When the feature is off, both routes and both SDK methods return `FEATURE_DISABLED`. A `PATCH /v1/me` body that contains `email` is `INVALID_INPUT` and names these routes when the feature is on, and `FEATURE_DISABLED` when it is off.

## Config

| Config | Default | Range |
| --- | --- | --- |
| `emailChange.ttlHours` | 24 | 1–168 |
| `emailChange.resendCooldownSeconds` | 60 | 1–86400 |

There is no new environment key.

## Stop

- Do not hand-roll an email write, a second token, or a session revoke after a change.
- Do not put `email` on `PATCH /v1/me`.
- Do not put the confirmation token in the current-address notice.
- Do not log the token or the new address.
- `sendMail` must not call back into AuthVora.
