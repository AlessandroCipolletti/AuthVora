# Passkeys

Feature `passkeys` is `tested`. Enable it with `features: ['passkeys']` and list `passkey` in `loginMethods`. `createFakeWebAuthn({ origin })` from `authvora/testing` signs ceremonies in memory. It is the only authenticator the tests and recipes use.

A passkey is a primary factor. It does not satisfy a TOTP policy. When TOTP still applies, passkey login returns `MFA_REQUIRED` instead of a session.

## Relying party

| Config | Env |
| --- | --- |
| `webauthn.rpId` | `AUTHVORA_WEBAUTHN_RP_ID` |
| `webauthn.origin` | `AUTHVORA_WEBAUTHN_ORIGIN` |
| `webauthn.publicBaseUrl` | `AUTHVORA_PUBLIC_BASE_URL` |

`webauthn: {}` ignores those environment variables. Omit `webauthn` to read them.

The origin is an absolute `http` or `https` origin with no wildcard. The RP id must equal the origin host, or be a dotted suffix of that host. A single-label RP id is allowed only when it is the whole host, so `com` is rejected for `https://app.example.com`. Production startup throws `INVALID_CONFIG` when both are set and they disagree. Development continues and doctor warns `WEBAUTHN_RP_MISMATCH`.

If either value is missing and `publicBaseUrl` is set, AuthVora fills the origin from that URL and the RP id from the host. A host with two labels is used as-is. A longer host uses its last two labels. Doctor warns `WEBAUTHN_RP_DERIVED`. Set both values explicitly before production.

`GET /v1/login-methods` includes `passkey` only when the method is listed, the feature is on, and both RP id and origin are set. Otherwise the method stays out of `methods`. Calling it then returns `LOGIN_METHOD_DISABLED`. Doctor errors `WEBAUTHN_RP_MISSING` when the method is listed without a relying party.

## Ceremonies

Challenges live in `authvora_webauthn_challenges` as SHA-256 hashes. They last 5 minutes, are single use, and are not stored in Redis. Credentials live in `authvora_webauthn_credentials`. Attestation must be `none`. The authenticator must set the user-present flag. ES256 P-256 keys are the only accepted algorithm. The signature is checked against `authenticatorData` and the SHA-256 of `clientDataJSON`. The origin must match exactly, and the RP id hash must match the configured RP id.

Registration without a session creates a user. `signupMode: 'inviteOnly'` returns `SIGNUP_INVITE_ONLY`. `requireAcceptedTerms` still applies. Registration with an access token links the passkey to that user and does not mint a session. Authentication without a session mints one, unless TOTP still applies. Authentication with an access token is step-up: the result is `{ ok: true }` and no new session. An email hint limits the allow-list to that user. An unknown email still returns a ceremony, and a credential for someone else fails with `WEBAUTHN_INVALID`.

The sign counter may stay at zero. Any later value must be greater than the stored count. A lower or equal count is `WEBAUTHN_INVALID`.

Deleting a passkey uses `CANNOT_UNLINK_LAST_FACTOR` when no password, OAuth identity, other passkey, or usable email OTP login would remain.

## HTTP

| Method | Path | Auth | Success |
| --- | --- | --- | --- |
| `POST` | `/v1/passkeys/register/begin` | Optional access token | 200 creation options |
| `POST` | `/v1/passkeys/register/finish` | Same access token when linking | 200 `{ passkey, session? }` |
| `POST` | `/v1/passkeys/authenticate/begin` | Optional access token | 200 request options |
| `POST` | `/v1/passkeys/authenticate/finish` | Same access token for step-up | 200 session, or `{ ok: true }` for step-up |
| `GET` | `/v1/passkeys` | Access token | 200 `{ passkeys }` |
| `DELETE` | `/v1/passkeys/:id` | Access token | 200 `{ ok: true }` |

Cookie mode requires `X-Authvora-CSRF` on every mutation. `GET` does not. A wrong origin or RP id is `WEBAUTHN_INVALID` (400).

## SDK

`passkeys.registerBegin`, `registerFinish`, `authenticateBegin`, `authenticateFinish`, `list`, and `remove`. Events are `passkey.registered`, `passkey.authenticated`, and `passkey.removed`. They do not include the private key or the challenge.

## Stop

- Do not accept a ceremony whose origin or RP id is not the configured pair.
- Do not treat a passkey as a substitute for TOTP when that policy is on.
- Do not log challenges or credential private keys. AuthVora does not see the private key.
