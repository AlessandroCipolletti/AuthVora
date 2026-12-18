# ADR 0024: Password hash algorithms

## Status

Accepted. Date: 2026-12-18.

## Context

[ADR 0004](0004-session-and-cookies.md) chose bcrypt so existing hashes could be imported unchanged. That still matters. Some hosts already store Argon2id, and a bcrypt-only import forces them to reset every password. Node does not ship Argon2. A required native module would break hosts that stay on bcrypt.

## Decision

1. **bcrypt remains the default** for new hashes. `passwordHash: 'argon2id'` or `AUTHVORA_PASSWORD_HASH=argon2id` selects Argon2id for new hashes. The setting does not decide how an existing hash is checked.
2. Verification follows the stored prefix. `$2a$`, `$2b$`, and `$2y$` use bcryptjs. `$argon2id$` uses Argon2id. `$argon2i$`, `$argon2d$`, plaintext, and any other string are rejected.
3. Import stores the hash it is given. It does not rehash and it does not accept plaintext. An Argon2id PHC string is a valid import. This supersedes the “Argon2id is not an import format” sentence in [ADR 0013](0013-import-uuids.md).
4. On a successful password login, when the stored hash is not the selected algorithm, or an Argon2id hash is below the configured memory or time, AuthVora writes a new active hash and keeps the previous one in history. Sessions are not revoked. The password did not change. If the password does not fit the selected algorithm, the stored hash stays and the login still succeeds.
5. bcrypt still rejects passwords longer than 72 bytes. Argon2id accepts up to 256 bytes. The policy ceiling is the algorithm that will hash the new password. Checking a stored bcrypt hash still uses 72 bytes.
6. Unknown-email login still runs one hash of the selected algorithm.
7. Argon2id is the optional package `@node-rs/argon2`, loaded only when a hash must be computed or checked. If the host selected Argon2id, or a stored hash is `$argon2id$`, and the package cannot be loaded, that operation fails with a config error that names the package. Production doctor fails the same way. Construction does not load the package. AuthVora does not fall back to bcrypt and does not download a binary on install.
8. Outside test mode the Argon2id floor is memory 19 MiB, time 2, and parallelism 1. Those are the defaults. Test mode may use a smaller memory cost. Doctor fails production when the floor is not met or the package is missing. The parameters are not secrets.

`passwordHash` and `AUTHVORA_PASSWORD_HASH` belong to the core registry entry. This is not a feature id.

## Consequences

- Hosts that do not set the algorithm keep today's bcrypt behavior, including cost 12 outside test mode.
- A host can turn on Argon2id and migrate stored bcrypt hashes at the next successful login.
- Both prefixes keep verifying for the life of 1.x. Changing the default algorithm would be a breaking change.
- [ADR 0004](0004-session-and-cookies.md) and [ADR 0021](0021-threat-model.md) stay the history of the bcrypt default. This ADR is the rule for a second algorithm.
