# Email OTP

Feature `email-otp` is `tested`. Enable it with `features: ['email-otp']` and list `email_otp` in `loginMethods`. This is a sign-in code. It is not email verification and not an email change.

The code is exactly 6 digits. The lifetime is exactly 5 minutes from issue. Neither value is host-configurable. `authvora_email_login_otps` stores the SHA-256 hash, the email, `expiresAt`, the attempt count, `consumedAt`, and the client IP. The raw code is not stored.

## Mail

`sendMail` is required when the method is enabled, unless `AUTHVORA_LOG_AUTH_EMAILS_TO_CONSOLE=true`. That flag is rejected in production. With the flag off, AuthVora does not write the code to the log. Doctor errors `EMAIL_OTP_MAIL_MISSING` when `email_otp` is listed and neither `sendMail` nor the console flag is set.

`GET /v1/login-methods` includes `email_otp` only when the method is listed, the feature is on, and mail can be delivered. Calling it otherwise returns `LOGIN_METHOD_DISABLED`.

`POST /v1/login/email-otp/request` always returns "If an account exists for that email, a sign-in code will be sent." Mail is sent only when a user exists, unless `emailOtpAllowSignup` or `AUTHVORA_EMAIL_OTP_ALLOW_SIGNUP` is true. The default is existing users only. Invite-only signup does not mail a code for an unknown address. A throw from `sendMail` rolls back the hash and still returns the generic message.

The message type is `email_otp`. `data.token` is the code and `data.expiresAt` is the deadline. A new code invalidates the previous unconsumed code for that email. Events `email_otp.requested` and `email_otp.verified` do not include the code. A request for an address with no user does not emit an event.

## Verify

`POST /v1/login/email-otp/verify` takes `{ email, code }` and, for a new user, `acceptedTermsAndPrivacy`. A match mints a session when the user may sign in and TOTP policy does not still require a challenge. A code at the 5-minute mark is `EMAIL_OTP_EXPIRED`. A wrong, reused, or burned code is `EMAIL_OTP_INVALID`. The fifth failure consumes the code. A disabled, deleted, or blacklisted user is `ACCOUNT_DISABLED` after a matching code.

With `emailOtpAllowSignup`, a matching code creates the user, sets `emailVerifiedAt`, and still honors the terms gate. Terms are checked before the code is consumed, so the same code can be submitted again with acceptance.

`login-abuse-protection` counts each request and each failed verify on the `otp` action, together with TOTP verify. An expired code counts. It returns `EMAIL_OTP_EXPIRED` until that failure activates the lock, then `RATE_LIMITED`. A locked key still returns this generic request message and does not send mail. Verify then returns `RATE_LIMITED`. The 5-attempt cap above is per code and still applies. See [Login abuse](login-abuse.md).

## HTTP

| Method | Path | Body | Success |
| --- | --- | --- | --- |
| `POST` | `/v1/login/email-otp/request` | `{ email }` | 200, always the same `message` |
| `POST` | `/v1/login/email-otp/verify` | `{ email, code }` | 200 session, or 401 `MFA_REQUIRED` |

Cookie mode requires `X-Authvora-CSRF`.

## Stop

- Do not log the code. Do not set the console flag in production.
- Do not change the 6-digit length or the 5-minute lifetime in config.
- Do not treat this route as email verification or email change.
