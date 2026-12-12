# ADR 0018: Email OTP

## Status

Accepted. Date: 2026-12-12.

## Context

Some hosts want a passwordless email code instead of a magic link. The code has to be short enough to type and short-lived enough that a leaked inbox is a small window. Generic responses matter so request endpoints do not become an account oracle. Mail delivery stays on the host `sendMail` hook.

## Decision

1. Feature id: `email-otp`. Method id: `email_otp`. Both are required ([ADR 0015](0015-login-methods.md)). `sendMail` is required when the method is enabled.
2. The code is **exactly 6 digits**. TTL is **5 minutes** from issue. Both values are fixed in v1, not host-configurable, so tests and docs cannot drift.
3. Store only a **hash** of the code, plus email, `expiresAt`, attempt count, `consumedAt`, and client IP when known. Table: `authvora_email_login_otps`.
4. Single use. A consumed or expired code fails with `EMAIL_OTP_EXPIRED` or `EMAIL_OTP_INVALID`. After **5** failed attempts the code is invalidated.
5. `POST /v1/login/email-otp/request` always returns a generic success body. Mail is sent only when a user exists, unless `AUTHVORA_EMAIL_OTP_ALLOW_SIGNUP=true`. The default is **existing users only**. Signup otherwise uses password, OAuth, or passkeys.
6. `POST /v1/login/email-otp/verify` with `{ email, code }` mints a session when the code matches, the user may log in, and TOTP policy does not still require a challenge ([ADR 0017](0017-totp.md)).
7. Request and verify are rate-limited by [ADR 0011](0011-login-abuse.md). A locked key still returns the generic request response and does not send mail.
8. Codes are never logged. `AUTHVORA_LOG_AUTH_EMAILS_TO_CONSOLE` may print the mail body in development only. It is forbidden in production doctor checks.
9. Issuing a new code invalidates the previous unconsumed code for that email.

## Consequences

- Events: `email_otp.requested` (no code in the payload) and `email_otp.verified`.
- Tests assert length 6, expiry at 5 minutes, reuse failure, and the generic request body for unknown emails.
- This is not email change and not the verification link used by `email-verification`.
