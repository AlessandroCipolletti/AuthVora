# ADR 0005: OAuth identity

## Status

Accepted. Date: 2026-12-12.

## Context

Matching a social login to a user by email alone links accounts the user did not intend to link, and it breaks when the provider omits email or the address changes. OAuth state kept only in process memory or in Redis would add infrastructure AuthVora does not require. v1 providers are Google, Facebook, GitHub, and Apple. GitHub and Apple details are [ADR 0020](0020-github-and-apple.md). Discord is post-v1.

## Decision

1. An OAuth identity is unique on **`(provider, subject)`**. `subject` is the provider's stable user id (`sub` for OIDC providers, the provider user id otherwise). Email is a snapshot, not the key.
2. Providers in v1: `google`, `facebook`, `github`, `apple`. Each is its own feature id (`oauth-google`, `oauth-facebook`, `oauth-github`, `oauth-apple`) and must also be listed in `AUTHVORA_LOGIN_METHODS` ([ADR 0015](0015-login-methods.md)).
3. Do not link or create a user from email alone. If the provider account is new, create a user only when the provider supplies an email (or the host has already collected one through a documented first-signup path). Otherwise fail with `OAUTH_EMAIL_REQUIRED`.
4. Store OAuth CSRF `state` in the database, about **10 minutes** TTL, single use. Include a PKCE verifier when the provider supports PKCE. When the provider returns an ID token, validate issuer, audience, and `nonce`.
5. `redirect_uri` is an exact-match allowlist. Reject open redirects.
6. The browser callback redeems a one-time exchange code (about **60 seconds**, single use) that the host trades for a session. Do not put the refresh token in the redirect query.
7. Redis is not required. State and one-time codes live in `authvora_oauth_states` and `authvora_oauth_exchange_codes`. Identities live in `authvora_oauth_identities`.
8. Unlink is allowed only when another login factor remains (`CANNOT_UNLINK_LAST_FACTOR`).
9. New social users use the same terms gate as password signup ([ADR 0006](0006-feature-selection.md)). When terms are required, a missing acceptance fails with `LEGAL_ACCEPTANCE_REQUIRED`.

## Consequences

- Provider token validation is covered by FakeOAuth tests and by the real validator path. Tests must reject state mismatch, bad audience, and reused exchange codes.
- `oauth-discord` may appear in the registry as unsupported. It is not a v1 feature. See [docs/limitations.md](../docs/limitations.md).
- Email on the identity row may drift from `authvora_users.email`. It does not retarget the user. Email change is post-v1.
