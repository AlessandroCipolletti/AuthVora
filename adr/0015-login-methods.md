# ADR 0015: Login methods

## Status

Accepted. Date: 2026-12-12.

## Context

A host that has Google credentials in the environment may still want the login screen to offer only password and Google. Feature flags turn code on. They are a poor switch for which buttons exist, and agents hardcode buttons when discovery is missing. A method with no feature, or a feature with no credentials, should fail at startup rather than at the first click.

## Decision

1. `AUTHVORA_LOGIN_METHODS` is a comma-separated list. Canonical ids: `password`, `google`, `facebook`, `github`, `apple`, `passkey`, `email_otp`.
2. Empty or unset defaults to **`password` only**.
3. Config wins over env when passed: `createAuthvora({ loginMethods, secondFactors, totpPolicy })`.
4. Second factors are separate: `AUTHVORA_SECOND_FACTORS=totp`. `AUTHVORA_TOTP_POLICY` is `off`, `optional`, or `required` ([ADR 0017](0017-totp.md)).
5. A method is usable only when **all** of these hold: the method is listed, its feature is enabled ([ADR 0006](0006-feature-selection.md)), and required credentials are present (OAuth client env, WebAuthn RP id and origin, mail adapter for `email_otp`).
6. `GET /v1/login-methods` returns `{ methods, secondFactors, totpPolicy, oauth }` where each provider reports `enabled` and `configured`. The host UI reads this. It does not hardcode the set.
7. Calling a disabled method returns **`LOGIN_METHOD_DISABLED` with HTTP 403**.
8. Doctor **errors** when a listed method lacks its feature or credentials. Doctor **warns** when a feature is enabled but its method is not listed (dead configuration).
9. Password is a core method. It does not require a separate feature id. OAuth, passkeys, and email OTP do.

Feature and method matrix:

| Method | Feature |
| --- | --- |
| `password` | `core` |
| `google` | `oauth-google` |
| `facebook` | `oauth-facebook` |
| `github` | `oauth-github` |
| `apple` | `oauth-apple` |
| `passkey` | `passkeys` |
| `email_otp` | `email-otp` |
| TOTP (second factor) | `totp` |

Sample hosts may set `LOGIN_METHODS=password,google,facebook`. GitHub, Apple, passkeys, and email OTP stay off until listed. The default for a new host is password only, not the sample list.

## Consequences

- Discovery and enforcement share one function, `loginMethods.getEffective()`. HTTP must not drift from it.
- `AUTHVORA_SKIP_EMAIL_VERIFICATION` is dev and test only. It is not a login method.
