# ADR 0021: Threat model and secure defaults

## Status

Accepted. Date: 2026-12-12.

## Context

AuthVora is an authentication library. A default that is convenient and weak becomes every host's default. Behavioral parity with an existing host application loses when it conflicts with a safer default. This ADR is the security bar for v1. Later steps implement the controls. They do not reopen them without a new ADR.

Production secret handling for operators is summarized in [docs/agents/security.md](../docs/agents/security.md). Residual risks that v1 accepts are also listed in [docs/limitations.md](../docs/limitations.md).

## Decision

**Secure defaults win.** If a familiar host flow stores raw session tokens, matches OAuth by email only, or skips CSRF on cookie mutations, AuthVora does not copy that flow.

### Assets

| Asset | Where it lives | v1 rule |
| --- | --- | --- |
| JWT signing secret | `AUTHVORA_JWT_SECRET` or `AUTHVORA_JWT_PRIVATE_KEY` | Host-held. HS256 is a shared secret. EdDSA keeps the private key on signing processes ([ADR 0025](0025-jwt-signing-keys.md)). Doctor-checked, never logged |
| Access and refresh tokens | Wire and HttpOnly cookies | Ids-only claims. HS256 by default. Optional EdDSA ([ADR 0025](0025-jwt-signing-keys.md)). Database stores hashes only |
| Session rows | `authvora_sessions`, `authvora_session_accesses` | Revocable. Rotation on refresh |
| Passwords | `authvora_user_passwords` | bcrypt cost ≥ 12 by default. Optional Argon2id ([ADR 0024](0024-password-hash-algorithms.md)). Server-side policy |
| Email OTP | `authvora_email_login_otps` | 6 digits, 5 minutes, hash only, single use |
| TOTP secret | `authvora_totp_secrets` | Encrypted or peppered with `AUTHVORA_TOTP_PEPPER` |
| Recovery codes | `authvora_totp_recovery_codes` | Hash only, single use |
| OAuth state and codes | `authvora_oauth_states`, `authvora_oauth_exchange_codes` | Single use, short TTL |
| OAuth subject link | `authvora_oauth_identities` | Unique `(provider, subject)` |
| Provider client secrets and Apple private key | Host config | Redacted. Not in manifest or MCP descriptions |
| Invite tokens | `authvora_tenant_invites` | High entropy, hash only, expiry enforced |
| Tenant API keys | `authvora_tenant_api_keys` | Prefix plus hash. Full secret shown once |
| MCP refresh tokens and client secrets | MCP tables | Hash plus rotation. PKCE required |
| Webhook endpoint secrets | `authvora_webhook_endpoints` | Shown once, AES-256-GCM at rest, used to sign. Not a one-way hash |
| Verification and reset tokens | User columns | Hash at rest, expiry, single use |
| `mfaToken` | Short-lived continuation | Not a session. Cannot call product routes |

### Attackers

| Attacker | Goal | Control |
| --- | --- | --- |
| Remote anonymous caller | Stuff passwords, flood resets, mint OTPs, scan errors for valid emails | Abuse counters ([ADR 0011](0011-login-abuse.md)). Generic credential and request responses |
| Cross-site page | Mutate cookie-authenticated state | CSRF on cookie mode ([ADR 0012](0012-csrf-and-auth-modes.md)). SameSite=Lax. HttpOnly |
| Open-redirect trick | Steal an OAuth code or MCP return | Exact-match redirect allowlists |
| Token thief with a leaked database | Replay sessions or codes | Store hashes. Rotation. Revoke on password change |
| OAuth mix-up | Bind the victim to the attacker's provider account | State, PKCE where supported, nonce, issuer, audience. No email-only link ([ADR 0005](0005-oauth-identity.md)) |
| Webhook URL | Make the host request metadata or private addresses | SSRF block. Loopback only with an explicit flag ([ADR 0014](0014-events-and-webhooks.md)) |
| Malicious tenant member | Read another tenant, or forge a founder transfer | Membership checks. Founder transfer rules. API keys resolve only to their tenant |
| XSS on the host origin | Read a bearer token the host stored in JavaScript | Document cookie mode. AuthVora does not instruct `localStorage` for access tokens |

A compromised host process or a stolen `AUTHVORA_JWT_SECRET` is outside the library's runtime controls. Doctor and redaction reduce accidental disclosure. They do not contain a hostile host.

### Controls that ship in v1

1. When auth mode is `cookie` or `both`, cookies are HttpOnly, `Secure` on HTTPS, and `SameSite=Lax` (`Strict` is an option) ([ADR 0004](0004-session-and-cookies.md)). The default auth mode is `bearer` ([ADR 0012](0012-csrf-and-auth-modes.md)). Browser hosts should opt into cookie mode. API clients stay on bearer.
2. Hash tokens at rest. Rotate refresh tokens. Reuse of a rotated refresh token revokes that session and emits `session.revoked`. It does not mint a new pair ([ADR 0004](0004-session-and-cookies.md)).
3. Revoke all sessions on password change, password reset, and required-factor removal.
4. Reject disabled, deleted, and blacklisted accounts.
5. Lean JWT claims. Reload user and membership on verify.
6. Doctor rejects a weak `AUTHVORA_JWT_SECRET` outside test mode.
7. bcrypt cost default 12. Argon2id is optional ([ADR 0024](0024-password-hash-algorithms.md)). Import accepts either stored prefix and does not rehash.
8. Password policy on the server.
9. Constant-time compares for API keys, OTP hashes, recovery codes, and token hashes.
10. Never log the JWT secret, reset or verification tokens, OTP codes, TOTP secrets, API keys, refresh tokens, or webhook secrets. `redactConfig` and `redactValue` cover doctor, inspect, and logs.
11. OAuth state, PKCE, nonce, and provider-plus-subject linking.
12. Exact `redirect_uri` allowlist.
13. Provider tokens checked for issuer and audience. FakeOAuth covers the negative cases.
14. Passkeys bound to RP id and origin. Challenges single use and short TTL ([ADR 0016](0016-passkeys.md)).
15. TOTP secret protected at rest. Skew ±1 step. Recovery codes hashed. Enrolled users cannot skip the challenge when policy is `optional` or `required` ([ADR 0017](0017-totp.md)).
16. Email OTP: 6 digits, 5 minutes, hashed, attempt cap, rate limit ([ADR 0018](0018-email-otp.md)).
17. Login, reset, and OTP limits by email key and IP key in the database.
18. CSRF required for cookie-mode mutations.
19. MCP and post-login redirects allowlisted.
20. Invite tokens: high entropy, hashed, expired.
21. Webhook SSRF checks and `verifyWebhookSignature` over the timestamp, a period, and the raw body ([ADR 0014](0014-events-and-webhooks.md)).
22. Email verification lockout is a signal plus a helper. The host mounts middleware.
23. Optional `captchaVerify`. AuthVora does not ship a CAPTCHA vendor.
24. Agent docs include a production secret checklist ([docs/agents/security.md](../docs/agents/security.md)).
25. Negative tests are required for each control a step introduces: weak JWT secret, open redirect, CSRF failure, OTP reuse, OAuth state mismatch, refresh reuse, disabled-user login.

### Residual risks (accepted for v1)

- Signup versus login timing can still hint that an email exists. Copy is generic. The oracle is not fully closed.
- HS256 remains the default and is a shared secret. The host must protect `AUTHVORA_JWT_SECRET`. EdDSA is opt-in ([ADR 0025](0025-jwt-signing-keys.md)). Either algorithm is ids-only, so a resource server still needs the database.
- Without `captchaVerify`, bots can hit public endpoints until abuse limits trip.
- Passkey strength depends on a correct RP id and origin. Production startup fails when those two values disagree. A pair that agrees and is still wrong for the real site is a host misconfiguration AuthVora cannot detect from outside ([ADR 0016](0016-passkeys.md)).
- A host that copies bearer tokens into JavaScript-accessible storage accepts XSS theft. Browser hosts should use cookie mode. The library default stays bearer so non-browser clients do not depend on cookies.
- bcrypt remains the default password hash so existing hashes import. Cost 12 is the bcrypt floor. Argon2id is opt-in ([ADR 0024](0024-password-hash-algorithms.md)). A stored hash is upgraded only on a later successful login.
- Accounts without a password can start an email change from a live session. The notice to the current address is the control. The confirmation token goes only to the new address ([ADR 0026](0026-email-change.md)). OAuth provider and subject do not change.

## Consequences

- Implementers do not weaken a control to match an older host. They add a hook if the host needs a product-specific step.
- `docs/limitations.md` repeats the residual risks in short form so agents do not "fix" them by treating a public key as authorization, adding a bundled CAPTCHA, or linking OAuth by email alone.
- Security tests are part of `pnpm run ci` once the code exists. This ADR does not add those tests. The storage and auth steps do.
