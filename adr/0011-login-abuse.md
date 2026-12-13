# ADR 0011: Login abuse protection

## Status

Accepted. Date: 2026-12-12.

## Context

Public signup, login, password reset, and one-time-code endpoints are abused by credential stuffing and inbox flooding. A Redis-backed limiter would add a required service. v1 already commits to database-backed OAuth state. Attempt counters belong in the same database.

## Decision

1. Feature id: `login-abuse-protection`. It is optional in the registry and expected on for any production host. Doctor warns when public auth routes are enabled without it.
2. Storage is the table `authvora_auth_attempts`. **Redis is not required** and is not a v1 limiter backend.
3. Keys are a normalized email and, when the HTTP adapter supplies an address, a hash of the client IP. Count by email and by IP. A lock on either key blocks the action.
4. Actions: `login`, `password_reset`, and `otp` (email OTP request and verify, and TOTP verify attempts against a challenge).
5. Columns: key, action, count, `windowStartedAt`, `lockedUntil`.
6. Defaults (configurable): a small window of failures (10 failures in 15 minutes per key) sets `lockedUntil`. Login then returns `ACCOUNT_TEMPORARILY_LOCKED` only after the lock is active. Before the lock, and for unknown emails, login returns generic `INVALID_CREDENTIALS`. Reset and OTP request stay generic success so the response does not reveal whether the account exists.
7. The counter covers password login, a wrong password on an unverified signup retry, password reset requests, email OTP request and verify, and TOTP verify. A lock blocks that retry, including a matching password. It does not replace provider rate limits on OAuth.
8. Constant-time comparison still applies to the secret being checked. The counter runs even when the compare fails.
9. Locks expire on their own. There is no public "unlock my IP" API in v1.

## Consequences

- Tests must show a locked key, a generic unknown-email response, and that a successful login does not leave the account locked.
- Hosts that want a CAPTCHA add `captchaVerify` ([ADR 0007](0007-host-hooks.md)). Abuse limits are the control AuthVora ships. CAPTCHA is not.
- See residual risk in [ADR 0021](0021-threat-model.md): bots can still call public endpoints until a window trips.
