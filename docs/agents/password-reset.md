# Password reset

Feature `password-reset` is `tested`. Enable it with `features: ['password-reset']` or `AUTHVORA_FEATURES`. The hash columns already live on `authvora_users`. Migrate does not add a table.

A request always returns the same message, whether or not an account exists: "If an account exists for that email, a password reset link will be sent." Unknown addresses, invalid email strings, deleted users, blacklisted users, users with no password, and a locked abuse key get that message and no mail. A disabled user who still has a password can reset when the key is not locked. Reset does not clear `disabled`. With `login-abuse-protection` on, each request counts toward the `password_reset` action for the email and the client IP. See [Login abuse](login-abuse.md).

## Config

| Config | Default | Range |
| --- | --- | --- |
| `passwordReset.ttlSeconds` | 3600 | 60–604800 |

`sendMail` is required unless `AUTHVORA_LOG_AUTH_EMAILS_TO_CONSOLE=true`. Skipping email verification does not remove this requirement. Production startup rejects the console flag. `createFakeMailer` from `authvora/testing` captures the message in memory.

## Mail and confirm

`sendMail` receives `type: 'password_reset'`, `to`, `locale` from `preferredLanguage`, and `data` with `token`, `expiresAt`, `firstName`, and `lastName`. The host builds the link from `data.token`. AuthVora stores the SHA-256 hash.

The mail call sits in the same transaction as the hash write. If `sendMail` throws, the hash is not kept and the HTTP body is still the generic message. That avoids telling the caller whether the address exists.

`password.reset({ token, password })` checks the token before the password policy. A bad or expired token is `INVALID_RESET_TOKEN` even when the new password is weak. A valid token with a weak password is `PASSWORD_TOO_WEAK`. Success clears the hash, stores a new bcrypt password, keeps the configured inactive history, and revokes every session for that user. Events are `password.changed` and, when a session was live, `session.revoked` with `reason: 'password_reset'`. The request itself emits `password.reset_requested`. Payloads do not include the token.

The link is single use. A second confirm fails.

## HTTP

| Method | Path | Body | Success |
| --- | --- | --- | --- |
| `POST` | `/v1/password/request-reset` | `{ email }` | 200, always the same `message` |
| `POST` | `/v1/password/reset` | `{ token, password }` | 200 `{ ok: true }` |

Cookie mode requires `X-Authvora-CSRF`. When the feature is off, both routes return `FEATURE_DISABLED` (404).

## Stop

- Do not hand-roll reset tokens or session revocation after a reset.
- Do not return a different message for an unknown email.
- Do not log the raw token. Do not set `AUTHVORA_LOG_AUTH_EMAILS_TO_CONSOLE` in production.
- `sendMail` must not call back into AuthVora.
