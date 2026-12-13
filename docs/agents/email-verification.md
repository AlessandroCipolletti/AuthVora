# Email verification

Feature `email-verification` is `tested`. Enable it with `features: ['email-verification']` or `AUTHVORA_FEATURES`. Columns already live on `authvora_users`. Migrate does not add a table.

Signup still returns a session. `emailVerifiedAt` stays null until the person confirms, unless `skipEmailVerification` or `AUTHVORA_SKIP_EMAIL_VERIFICATION=true`. That flag is for tests and development. Production startup rejects it.

Signing up again with the same unverified, active email does not create a second user. When the password matches, AuthVora rotates the verification token, sends a new message, and returns a session for that user. The stored password stays the same. A different password is `EMAIL_IN_USE` and does not rotate the token or send mail. A matching retry inside the resend cooldown is `RESEND_COOLDOWN` and does not rotate the token. A verified address, or an unverified address that is disabled, deleted, or blacklisted, is still `EMAIL_IN_USE`. When `login-abuse-protection` is on, a wrong password on that retry counts as a failed login. An active lock blocks the retry, including a matching password, with `ACCOUNT_TEMPORARILY_LOCKED`. A successful retry clears that email's login counter and leaves the IP counter.

The first message goes out during signup. `sendMail` runs in that transaction. If it throws, signup rolls back and the same email can be tried again. `onUserCreated` does not run for that failed attempt.

## Config

| Config | Default | Range |
| --- | --- | --- |
| `emailVerification.graceHours` | 24 | 1–8760 |
| `emailVerification.resendCooldownSeconds` | 60 | 1–86400 |
| `emailVerification.tokenTtlHours` | 24 | 1–168 |

`sendMail` is required when this feature is on, unless verification is skipped or `AUTHVORA_LOG_AUTH_EMAILS_TO_CONSOLE=true`. The console flag prints the token locally. Production startup rejects it. In development, `authvora doctor` warns with `AUTH_EMAILS_CONSOLE` and `SKIP_EMAIL_VERIFICATION`.

`createFakeMailer` from `authvora/testing` records messages in memory. It does not use the network.

## Mail

`sendMail` receives:

| Field | Meaning |
| --- | --- |
| `type` | `email_verification` on signup and resend, `email_verified` after the first successful confirm |
| `to` | Account email |
| `locale` | `preferredLanguage`, or null |
| `data.token` | Raw token for `email_verification` only. The host builds the link. AuthVora does not know the site URL |
| `data.expiresAt` | ISO expiry for `email_verification` |
| `data.firstName`, `data.lastName` | Profile fields, or null |

Only the SHA-256 hash is stored. Confirm clears that hash, so the link is single use. A second confirm is `INVALID_VERIFICATION_TOKEN`. Resend replaces the hash and the previous link dies. A thrown `email_verified` notice does not undo the confirm.

`sendMail` must not call back into AuthVora. The signup call is still on the stack.

## API

| Call | Result |
| --- | --- |
| `email.confirm(token, context?)` | Issued session. Sets `emailVerifiedAt`, clears the token, and emits `email.verified` |
| `email.send(accessToken)` | `{ message, retryAfterSeconds }`. This is the resend |
| `email.lockoutStatus(userId)` | `{ lockout, hoursRemaining }` from the database |

`sessions.verifyAccess` adds `emailVerificationLockout` and `emailVerificationHoursRemaining` while this feature is on. Verify still returns 200 after the grace window. Login is not blocked.

HTTP: `POST /v1/email/confirm` with `{ token }`, and `POST /v1/email/resend` with the access token (bearer or the access cookie). Cookie mode still requires `X-Authvora-CSRF`.

## Lockout

Lockout is a signal the host enforces. Grace is measured from `createdAt`. A verified user is never locked. After the grace window, an unverified user is locked.

```ts
import { assertEmailVerificationUnlocked, isEmailVerificationLockout } from 'authvora/server'

if (isEmailVerificationLockout(user, { graceHours: 24 }, new Date())) {
  assertEmailVerificationUnlocked(user, { graceHours: 24 }, new Date())
}
```

`assertEmailVerificationUnlocked` throws `EMAIL_NOT_VERIFIED_LOCKOUT` (403). `hoursRemaining` is null when the user is verified or already locked. Otherwise it is hours left in the grace window.

Leave these AuthVora routes reachable while the rest of the product is locked: signup, login, logout, refresh, verify, email confirm, email resend, password request-reset, and password reset. AuthVora does not ship that middleware or a route allowlist.

## Codes

`INVALID_VERIFICATION_TOKEN` (400, missing, unknown, expired, or already used), `RESEND_COOLDOWN` (429, body `retryAfterSeconds` and a `Retry-After` header), `EMAIL_SEND_FAILED` (502), `EMAIL_NOT_VERIFIED_LOCKOUT` (403, from the helper), `FEATURE_DISABLED` (404) when the feature is off. A locked unverified retry is `ACCOUNT_TEMPORARILY_LOCKED` (429) from login abuse protection.

## Stop

- Do not hand-roll verification tokens, grace, or a lockout check.
- Do not store or log the raw token. The console flag is the local exception, and it is forbidden in production.
- Do not treat `emailVerifiedAt: null` as a bug when this feature is off.
- Do not block `POST /v1/verify` if the client needs the lockout flag.
