# ADR 0004: Session and cookies

## Status

Accepted. Date: 2026-12-12.

## Context

Sessions are the credential AuthVora issues after a primary factor (and after a second factor when policy requires one). A fat JWT that embeds the user profile goes stale when the account is disabled. A raw token stored in the database is a second copy of the secret. Cookie defaults must be safe for a browser backend-for-frontend without forcing every API client onto cookies.

## Decision

1. Sign access and refresh tokens as **HS256** JWTs with `AUTHVORA_JWT_SECRET` by default. EdDSA is opt-in in [ADR 0025](0025-jwt-signing-keys.md), not a replacement. See [ADR 0021](0021-threat-model.md).
2. Claims are **ids only**: `sub` (user id), `sid` (session id), optional `tid` (active tenant id), optional `amr` (authentication methods). Do not embed email, role, or profile. On verify, load the user and membership from the database so disable, delete, blacklist, and role changes apply immediately.
3. Persist **hashes**, not raw JWTs. `authvora_sessions` stores the refresh-token hash, user id, optional active tenant id, expiry, disabled flag, ip, user agent, optional label, `createdAt`, and `lastSeenAt`. `authvora_session_accesses` stores the access-token hash, session id, and `lastActiveAt`.
4. Default TTLs: access **1 hour**, refresh **7 days**. Both are configurable.
5. **Rotate** the refresh token on every refresh. Presenting a refresh token that was already rotated does not mint a new pair. AuthVora revokes that session, logs the reuse, and emits `session.revoked`. Other sessions for the same user stay until password change, password reset, required-factor removal, or an explicit revoke.
6. Revoke all sessions for the user on password change, password reset, and on MFA disable paths that remove a required factor.
7. Reject login and token verify for disabled, deleted, or blacklisted accounts (`ACCOUNT_DISABLED` or `SESSION_REVOKED` as appropriate).
8. Cookie defaults when the handler sets cookies: **HttpOnly**, **Secure** when the request is HTTPS, **SameSite=Lax**. `SameSite=Strict` is a documented option. Cookie names and parent domain are configurable.
9. Auth mode is `bearer`, `cookie`, or `both`. CSRF rules are [ADR 0012](0012-csrf-and-auth-modes.md). Do not tell hosts to put access tokens in `localStorage` when cookie mode is in use.
10. Password hashes default to **bcrypt**. Default cost is **12** (configurable, never below 12 outside tests). Keep the active row plus a configurable history (default last 5 inactive). Existing bcrypt hashes import unchanged. Argon2id is an opt-in algorithm in [ADR 0024](0024-password-hash-algorithms.md), not a replacement.
11. Password policy is enforced on the server. Default: minimum 8 characters, one lowercase letter, and either one uppercase letter or one digit. The host may replace the policy in config. Client-only checks are not the control.
12. Doctor rejects a short or low-entropy `AUTHVORA_JWT_SECRET` outside test mode.

## Consequences

- Session list, revoke-one, and revoke-all are core session APIs (`sessions.listForUser`, `sessions.revoke`, `sessions.revokeAllForUser`).
- The session response is lean: `{ accessToken, refreshToken, user, tenantId, role }`. The host adds product fields in `enrichSession` ([ADR 0007](0007-host-hooks.md)).
- Old host sessions are not imported. See [ADR 0013](0013-import-uuids.md).
