# Login abuse protection

Feature `login-abuse-protection` is `tested`. Enable it with `features: ['login-abuse-protection']`. It is optional and expected on for any production host. Counters live in `authvora_auth_attempts`. Redis is not required and is not a limiter backend.

Doctor warns `LOGIN_ABUSE_DISABLED` in development and production when the feature is off. Test mode skips that warning. The warning does not by itself fail `authvora doctor`.

## Keys and actions

Each counter is one row for a key and an action. The key is `e:` plus the SHA-256 of the normalized email, and, when the caller supplies a client IP, `i:` plus the SHA-256 of that address. Email is trimmed and lowercased, so `Ada@Example.com` and `ada@example.com` share a key. The HTTP adapter reads the client IP from the first `X-Forwarded-For` entry only when `trustProxy` is true. The default is false, so a browser-supplied header is ignored. Overwrite that header at the edge before enabling it. A value the browser supplied can skip the IP limit or lock someone else's address. The email counter does not depend on `trustProxy`. A lock on either key blocks the action.

| Action | What increments it |
| --- | --- |
| `login` | A failed password login, and a wrong password on an unverified signup retry |
| `password_reset` | Every password-reset request |
| `otp` | Every email OTP request, a failed or expired email OTP verify, and a failed TOTP verify |
| `email_change` | Every email-change request, and a bad confirm |

OAuth provider limits are separate. This counter does not replace them.

## Window and lock

| Config | Env | Default | Range |
| --- | --- | --- | --- |
| `loginAbuse.maxFailures` | `AUTHVORA_LOGIN_ABUSE_MAX_FAILURES` | 10 | 1–100 |
| `loginAbuse.windowMinutes` | `AUTHVORA_LOGIN_ABUSE_WINDOW_MINUTES` | 15 | 1–1440 |

`window_started_at` is the start of the current window. When that window is older than `windowMinutes` and `locked_until` is not in the future, the next attempt starts a new window at count 1.

The attempt that reaches `maxFailures` sets `locked_until` to now plus `windowMinutes`. Later attempts do not extend that timestamp. There is no unlock API. When `locked_until` has passed, the next attempt starts a fresh window.

A successful password login clears the email `login` key, so a good password does not leave that account one failure from a lock. It does not clear the client IP key. A successful unverified signup retry clears that email key the same way. A lock rejects the retry, including the matching password, with `ACCOUNT_TEMPORARILY_LOCKED`. A successful email OTP verify or TOTP verify clears the email `otp` key the same way. The IP count stays until the window or `locked_until` expires. A lock that is already active still rejects the correct password or code until `locked_until`.

## Responses

Password login returns `INVALID_CREDENTIALS` before a lock, including a fresh unknown email. The attempt that activates a lock, and every later attempt while it holds, returns `ACCOUNT_TEMPORARILY_LOCKED` (429) with `retryAfterSeconds`. HTTP also sets `Retry-After`. That code does not say whether the email exists. A correct password does not mint a session while the key is locked.

Password-reset requests and email OTP requests always return the same generic message. Mail is not sent when the key is locked, including the request that trips the lock. Unknown addresses stay on that same message.

Email OTP verify returns `EMAIL_OTP_INVALID` before the lock and `RATE_LIMITED` (429) once the lock is active, including a correct code. An expired code counts as a failed verify. It returns `EMAIL_OTP_EXPIRED` until that failure activates the lock, then `RATE_LIMITED`. TOTP verify returns `TOTP_INVALID` before the lock and `RATE_LIMITED` once it is active. The per-code cap of 5 is unchanged. Counters use a compare-and-set write so two parallel attempts cannot both store the same count.

With the feature off, these routes behave as they do without a shared counter.

## CAPTCHA

`captchaVerify` is optional. When it is set, AuthVora calls it before signup, password login, and email OTP request. The input is `{ action, token, email, ip }`. `action` is `signup`, `login`, or `otp`. `token` is the JSON `captchaToken`, or null. Return `false` and AuthVora throws `INVALID_INPUT`. A thrown `AuthvoraError` is passed through. AuthVora does not ship a CAPTCHA vendor. `redactConfig` reports `hasCaptchaVerify` and does not include the token.

## Stop

- Do not add Redis as a required limiter.
- Do not return a different reset or OTP request message for an unknown email or a locked key.
- Do not log emails, IP addresses, or CAPTCHA tokens from this table. The stored key is a hash.
- Do not treat a lock as a permanent ban. It expires on its own.
