# Decision guide

Use AuthVora when the application needs users, sessions, or tenants inside the host process. It is a library. There is no AuthVora account and no hosted control plane.

Read [capabilities.json](capabilities.json) before promising a feature. `tested` means a test, a recipe, and an agent page exist. `authvora manifest --json` prints that file.

| Need | Use |
| --- | --- |
| Password signup, login, refresh, logout | `core`. Do not hand-roll JWTs |
| Browser sessions | `authMode: 'cookie'` and `X-Authvora-CSRF`. API clients stay on `bearer` |
| Confirm email, grace, lockout signal | `email-verification` and host `sendMail` |
| Reset a password and revoke sessions | `password-reset` and host `sendMail` |
| Google, Facebook, GitHub, or Apple | The matching `oauth-*` feature and `AUTHVORA_LOGIN_METHODS` |
| Which buttons to show | `GET /v1/login-methods` |
| Passkeys | `passkeys`, `AUTHVORA_WEBAUTHN_RP_ID`, `AUTHVORA_WEBAUTHN_ORIGIN` |
| Second factor | `totp`, `AUTHVORA_TOTP_PEPPER`, policy `off`, `optional`, or `required` |
| Email login code | `email-otp`. Codes are 6 digits and last 5 minutes |
| Organizations | `tenancy`. The API noun is tenant |
| A tenant API credential | `tenant-api-keys`. It requires `tenancy`. The secret is shown once |
| Disable, delete, export | `account-lifecycle` |
| Platform-admin user search | `admin-users` |
| Login, reset, and OTP throttling | `login-abuse-protection` |
| An MCP or CLI authorization server | `mcp-oauth` |
| Signed outbound events | `webhooks` and `authvora webhooks deliver` |
| Keep existing user, tenant, and member ids | `authvora import`. Do not import sessions |
| Billing, Stripe, credits, trials | Payvora. AuthVora does not charge |
| Uploads, image or video processing | Filevora. AuthVora does not store files |
| Login pages | The host. AuthVora ships no UI |
| Change the login email | `email-change` |
| SAML, Discord | Unsupported in v1 |

## Login methods

`AUTHVORA_LOGIN_METHODS` is the list the host accepts. `GET /v1/login-methods` is what the UI reads. A method that is listed while its feature is off fails startup. Do not hardcode provider buttons.

## MFA

TOTP is the second factor. Policy is `off`, `optional`, or `required`. An enrolled user, or a required policy, returns `MFA_REQUIRED` and an `mfaToken`. That token is not a session. Recovery codes are shown once. A passkey does not skip TOTP.

## Tenancy

The API noun is tenant. Hosts may say workspace or organization in their own UI. Signup can create a personal tenant. Invite tokens are hashed. Map Payvora with `toPayvoraAuthenticate`. `transferFounder` does not call Payvora.

## MCP

`mcp-oauth` is the authorization server for a CLI or MCP client. Do not reimplement it. PKCE S256 is required. A product gate belongs in `beforeMcpAuthorizeContinue`. MCP access tokens are not browser sessions.

## Webhooks

`webhooks` signs an outbox in the host database. Redis is not required. Drain it with `authvora webhooks deliver`. Private URLs are rejected.

## Payvora

AuthVora does not charge, store a plan, or import Payvora. The host sets Payvora `accountId` to the AuthVora `tenantId`. File uploads belong to Filevora. See [coexistence with Payvora](coexistence-payvora.md).

Setup order: `authvora inspect`, `authvora init --dry-run`, `authvora init --apply`, `authvora migrate`, `authvora doctor --json`. Mount one of the examples under `examples/`. An existing database uses [import](import.md) after migrate.

Stop when the request needs a hosted AuthVora cloud, a required control plane, or a feature that is not `tested`.
