# ADR 0025: JWT signing keys

## Status

Accepted. Date: 2026-12-18.

## Context

[ADR 0004](0004-session-and-cookies.md) signs access and refresh tokens with HS256. Any process that can verify a token can also forge one, because the key is a shared secret. Some hosts want the private key to stay on the processes that mint tokens. That limit is real. The tokens are still ids-only, and `verifyAccess` still loads the user and the session. A public key does not make the JWT a source of authorization.

## Decision

1. **HS256 remains the default**, using `AUTHVORA_JWT_SECRET`. Existing tokens and hosts keep working.
2. `jwtAlg: 'EdDSA'` or `AUTHVORA_JWT_ALG=EdDSA` signs with Ed25519 through `node:crypto`. There is no new dependency. RS256 and ES256 are not part of this decision.
3. EdDSA requires `AUTHVORA_JWT_PRIVATE_KEY`, a PKCS8 PEM. The public key is derived. `AUTHVORA_JWT_KEY_ID` is the `kid`. When it is omitted, AuthVora derives a short id from the public key. `AUTHVORA_JWT_PREVIOUS_PUBLIC_KEYS` is an optional list of public PEM keys that still verify and do not sign. A previous id is derived from that public key, unless the entry starts with `kid:<id>:`. That prefix is required when the retired key used an explicit id. Changing `jwtAlg` rejects tokens from the other algorithm.
4. One algorithm is active. A private key while the algorithm is HS256, or an HMAC secret while the algorithm is EdDSA, is a startup error.
5. The header `alg` must match the active algorithm. An HS256 token is rejected in EdDSA mode, and the reverse. `alg: none` stays rejected. `kid` is a header, not a claim. The claim set does not grow.
6. The same signer covers session access tokens, session refresh tokens, and MCP access tokens.
7. New tokens use the current private key and its `kid`. A token whose `kid` matches a previous public key verifies until it expires. A `kid` that matches nothing fails the signature.
8. `GET /v1/jwks` is a public core route. HS256 returns `{ keys: [] }` and never returns the HMAC secret. EdDSA returns the current public key and any previous public keys.
9. Production doctor fails EdDSA when the private key is missing, is not a PKCS8 Ed25519 key, or a previous entry is not an Ed25519 public key. Doctor output and `redactConfig` show `jwtAlg` and `jwtKid` only. They never include a PEM or the HMAC secret.

This supersedes only the “asymmetric signing is post-v1” sentences in [ADR 0004](0004-session-and-cookies.md) and [ADR 0021](0021-threat-model.md).

## Consequences

- Hosts that do not set the algorithm keep today's HS256 behavior.
- A verifying process can check a signature without the private key. It still needs the database to decide that the account and the session are allowed.
- Changing the default algorithm would be a breaking change. Both algorithms stay ids-only for the life of 1.x.
- [ADR 0004](0004-session-and-cookies.md) remains the history of the HS256 default.
