# ADR 0016: Passkeys

## Status

Accepted. Date: 2026-12-12.

## Context

WebAuthn is only as strong as the relying party id and origin the host configures. A challenge that can be replayed, or a credential accepted for a different origin, is not a passkey. v1 needs passwordless login and step-up on an existing session, behind the login-methods gate.

## Decision

1. Feature id: `passkeys`. Method id: `passkey`. Both are required ([ADR 0015](0015-login-methods.md)).
2. Relying party id and origin come from `AUTHVORA_WEBAUTHN_RP_ID` and `AUTHVORA_WEBAUTHN_ORIGIN`. If either is omitted, doctor may derive them from the public base URL and must warn. Production startup **errors** when the origin and RP id disagree (RP id must be a registrable suffix of the origin host).
3. Verification **binds** the ceremony to that RP id and origin. No wildcard origins.
4. Challenges live in `authvora_webauthn_challenges`: single use, about **5 minutes** TTL, type `registration` or `authentication`, optional user id (null for discoverable authentication).
5. Credentials live in `authvora_webauthn_credentials`: user id, credential id, public key, sign count, transports, AAGUID, timestamps, optional nickname. Reject a sign count that goes backwards when the authenticator reports one.
6. Prefer **discoverable** credentials for passwordless login. Non-discoverable registration is allowed when linking a passkey to an existing session.
7. Passkeys are a primary factor when `passkey` is listed, and they may be used as step-up when the host asks for a second ceremony on an authenticated session. They do not replace TOTP policy. If TOTP policy says the user must complete TOTP, a passkey login still continues to the MFA challenge unless the host sets policy to `off`.
8. Ceremony state is not stored in Redis.

## Consequences

- FakeWebAuthn in `authvora/testing` covers register and authenticate without a browser authenticator.
- Doctor warns when it derives a missing RP id or origin from the public base URL. Production startup errors when the configured origin and RP id disagree. Tests reject an origin mismatch (`WEBAUTHN_INVALID`). A pair that agrees and is still wrong for the real site is a host misconfiguration ([ADR 0021](0021-threat-model.md)).
- Removing the last factor follows `CANNOT_UNLINK_LAST_FACTOR`.
