# ADR 0020: GitHub and Apple

## Status

Accepted. Date: 2026-12-12.

## Context

Google and Facebook are authorization-code providers with a query callback. GitHub needs email scope because the profile email is often private. Apple sends the callback as `form_post` and may omit email after the first authorization. Both still follow the identity rule in [ADR 0005](0005-oauth-identity.md): provider plus subject, not email.

## Decision

### GitHub (`oauth-github`, method `github`)

1. Authorization-code flow. Request scopes `read:user` and `user:email`.
2. Subject is the GitHub numeric user id, stored as a string.
3. Email: use the primary verified email. If it is missing or unverified, fail with `OAUTH_EMAIL_REQUIRED`. The strict check is the default. A host may set `github.requireVerifiedEmail: false` only for local development. Production doctor warns when that flag is off.
4. Callback is `GET`. State and PKCE follow [ADR 0005](0005-oauth-identity.md).

### Apple (`oauth-apple`, method `apple`)

1. Authorization-code flow with `response_mode=form_post`. The callback route accepts **POST** as well as GET.
2. Subject is Apple's `sub`. It is stable per team and client. Do not key off email.
3. Validate the Apple identity token: issuer, audience (the Services ID), and nonce.
4. Email is required on **first signup** and comes only from the verified identity token. The unsigned form `user` JSON may supply the name and is not an email source. If the identity is new and the token has no email, fail with `OAUTH_EMAIL_REQUIRED`. If the identity already exists, email may be absent and login still succeeds. See [ADR 0022](0022-apple-token-email.md).
5. Client configuration is the Services ID, Team ID, Key ID, and the Apple private key. Doctor errors when the method is listed and any of those are missing. The private key is redacted in doctor output.
6. Name, when Apple sends it, is applied on first signup only. Later logins do not overwrite the profile from an empty name claim.

### Shared

- Both features use `authvora_oauth_identities`, `authvora_oauth_states`, and `authvora_oauth_exchange_codes`.
- Redirect URIs are exact-match allowlisted.
- FakeOAuth tests cover a missing GitHub email, an Apple form POST, and a repeat Apple login without email.

## Consequences

- Hosts enable these by feature plus `AUTHVORA_LOGIN_METHODS`. Credentials in the environment do not enable the button by themselves ([ADR 0015](0015-login-methods.md)).
- Discord is not part of this decision. It stays unsupported.
