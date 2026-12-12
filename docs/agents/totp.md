# TOTP

Feature `totp` is `tested`. Enable it with `features: ['totp']` and list `totp` in `secondFactors`. It is not a login method. `totpCode(base32Secret, now, windowStep)` from `authvora/testing` produces the current code for tests and recipes.

## Policy

`totpPolicy` or `AUTHVORA_TOTP_POLICY` is `off`, `optional`, or `required`. When the feature is on and the policy is unset, the policy is `optional`. When the feature is off, it is `off`.

| Policy | Behavior |
| --- | --- |
| `off` | No challenge, even if a secret exists. Enroll routes return `FEATURE_DISABLED` |
| `optional` | Challenge only when the user has an active secret |
| `required` | Every interactive login must finish TOTP. A user with no active secret gets `MFA_REQUIRED` and an enroll continuation, not a session |

Password signup, password login, email confirm, OAuth exchange, passkey login, and email OTP login all pass through this gate. `sessions.create` and refresh do not. An `mfaToken` is not an access token. `POST /v1/verify` with that token returns 401.

The continuation lasts 5 minutes, is single purpose, and is stored as a SHA-256 hash. `purpose` is `verify` when a secret is active and `enroll` when policy is `required` and no secret is active. Sending an enroll token to `POST /v1/mfa/totp/verify` returns `TOTP_INVALID` and does not issue a session. Five wrong verify attempts consume the token. When `login-abuse-protection` is on, failed verify attempts also increment the `otp` counter. A locked key returns `RATE_LIMITED` and does not issue a session, including for a correct code. See [Login abuse](login-abuse.md).

## Enrollment

`enrollBegin` returns a base32 secret and an `otpauth://` URI once. The database stores AES-256-GCM ciphertext. The key is SHA-256 of `AUTHVORA_TOTP_PEPPER` (`totpPepper`). The pepper is not the JWT secret. Test mode accepts any non-empty pepper. Development doctor warns when it is missing or weak. Production doctor fails with `TOTP_PEPPER_MISSING` or `TOTP_PEPPER_WEAK`, and enroll throws `INVALID_CONFIG` for a missing or weak pepper.

`enrollConfirm` checks a 6-digit code, marks that secret active, and returns 8 recovery codes once. Codes look like `XXXX-XXXX` and avoid `0`, `O`, `1`, and `I`. Only the SHA-256 of the normalized code is stored. Each code works once. Regenerating replaces the whole set. Confirm with an enroll `mfaToken` also returns a session. Confirm with an access token returns the codes only.

There is one active secret per user. A new begin replaces a pending secret and leaves the active secret in place until confirm. The code window is one 30-second step on either side. A step two away is rejected. Comparison is constant time.

Disable and regenerate accept exactly one of the current password, a current TOTP code, or an unused recovery code. Disable deletes the secret and recovery codes and revokes every session for that user. There is no "remember this browser" flag.

## HTTP

| Method | Path | Body | Success |
| --- | --- | --- | --- |
| `POST` | `/v1/mfa/totp/enroll/begin` | access token or `{ mfaToken }` | 200 `{ secret, otpauthUri }` |
| `POST` | `/v1/mfa/totp/enroll/confirm` | `{ code }` plus access token or `mfaToken` | 200 `{ recoveryCodes, session? }` |
| `POST` | `/v1/mfa/totp/verify` | `{ mfaToken, code }` or `{ mfaToken, recoveryCode }` | 200 session |
| `POST` | `/v1/mfa/totp/recovery-codes` | access token and one proof | 200 `{ recoveryCodes }` |
| `DELETE` | `/v1/mfa/totp` | access token and one proof | 200 `{ ok: true }` |

`MFA_REQUIRED` is HTTP 401. The body adds `mfaToken`, `totpRequired: true`, and `enrollmentRequired`. `TOTP_INVALID` is 401. When `totp` is not in `secondFactors`, these routes return `LOGIN_METHOD_DISABLED`.

Events are `totp.enrolled`, `totp.disabled`, `mfa.challenged`, and `mfa.verified`. They do not include the secret, the code, the recovery code, or the `mfaToken`. AuthVora does not mail the TOTP secret.

## Stop

- Do not log the pepper, the base32 secret, recovery codes, or the `mfaToken`.
- Do not issue a session from an enroll token via the verify route.
- Do not skip the challenge when policy is `required`.
- `redactConfig` reports `hasTotpPepper` only.
