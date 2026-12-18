# Limitations

`core` password signup and sessions, email verification, password reset, email change, Google, Facebook, GitHub, and Apple sign-in, passkeys, TOTP, email OTP, tenancy, tenant API keys, account lifecycle, admin user search, login abuse protection, MCP OAuth, and signed webhooks are `tested`. Storage and `authvora migrate` exist. The lists below are product limits, not a backlog to implement inside v1.

Decisions: [ADR 0009](../adr/0009-no-ui-no-hosted-control-plane.md), [ADR 0002](../adr/0002-scope-split.md), [ADR 0021](../adr/0021-threat-model.md).

## Out of v1

- **SAML and enterprise IdP SSO.** Not shipped. `saml-sso` is unsupported.
- **Discord OAuth.** Not shipped. `oauth-discord` is unsupported. v1 providers are Google, Facebook, GitHub, and Apple.
- **Login UI.** No pages and no React, Vue, or other components. The host builds the screens.
- **Hosted control plane.** Unsupported. No AuthVora account and no required cloud.
- **Billing.** Plans, Stripe, credits, trials, and checkout are Payvora. AuthVora does not import Payvora.
- **File pipeline.** Uploads, processing, and delivery are Filevora. AuthVora does not import Filevora.
- **Redis.** Not required. OAuth state, one-time codes, abuse counters, and the webhook outbox use the host database.
- **Session import.** Legacy sessions, refresh tokens, and access tokens are not imported. Users sign in again. A dual-read window is a host choice. AuthVora does not read the legacy cookie.
- **Bundled CAPTCHA.** Optional host hook `captchaVerify` only.

## Residual security risks

These stay true in v1. Do not close them by weakening another control. Full model: [ADR 0021](../adr/0021-threat-model.md).

- **Enumeration.** Generic login, reset, and OTP responses reduce account oracles. Timing can still hint that an email exists. Unknown-email login still runs bcrypt. See [performance](performance.md).
- **Password hash upgrade.** bcrypt remains the default. A stored hash changes only on a later successful login, and only when the selected algorithm or the Argon2id memory or time is higher and the password fits that algorithm. A longer Argon2id password keeps its hash if the setting returns to bcrypt. Plaintext passwords are not hashed on import.
- **Email change without a password.** Passkey-only and OAuth-only accounts can start a change from a live session. The notice to the current address is the control. The confirmation token goes only to the new address. OAuth provider and subject do not change. See [ADR 0026](../adr/0026-email-change.md).
- **Token signing.** HS256 remains the default. The host must protect `AUTHVORA_JWT_SECRET`. EdDSA is opt-in and keeps the private key on signing processes. Either algorithm is ids-only, so a resource server still needs the database. A public key is not authorization.
- **CAPTCHA is optional.** Without `captchaVerify`, bots can call public endpoints until database abuse limits trip.
- **Passkey configuration.** WebAuthn is only as strict as `AUTHVORA_WEBAUTHN_RP_ID` and `AUTHVORA_WEBAUTHN_ORIGIN`. Production startup fails when they disagree. Doctor warns when it has to derive a missing value. A consistent pair that is still wrong for the real site is a host misconfiguration.
- **Browser token storage.** Cookie mode keeps access tokens out of JavaScript. A host that copies them into `localStorage` accepts XSS theft.
