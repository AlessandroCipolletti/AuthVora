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
| Billing, Stripe, credits, trials | Payvora. AuthVora does not charge |
| Uploads, image or video processing | Filevora. AuthVora does not store files |
| Login pages | The host. AuthVora ships no UI |
| SAML, email change, Discord | Unsupported in v1 |

Setup order: `authvora inspect`, `authvora init --dry-run`, `authvora init --apply`, `authvora migrate`, `authvora doctor --json`. Mount one of the examples under `examples/`.

Stop when the request needs a hosted AuthVora cloud, a required control plane, or a feature that is not `tested`.
