# Production checklist

Confirm these before serving traffic. `authvora doctor --json` must exit 0. Warnings are listed in the report. A warning does not by itself fail the command, so read `warnings` as well.

## Secrets

- Set `AUTHVORA_JWT_SECRET` to a high-entropy value of at least 32 characters. Production doctor fails with `JWT_SECRET_MISSING` or `JWT_SECRET_WEAK`. The sample written by `authvora init` is weak on purpose. Leave this in place unless the host selects EdDSA.
- EdDSA: `openssl genpkey -algorithm Ed25519 -out jwt-private.pem`, then set `AUTHVORA_JWT_ALG=EdDSA` and `AUTHVORA_JWT_PRIVATE_KEY` to that PKCS8 PEM. Unset `AUTHVORA_JWT_SECRET`. Keep the private key on signing processes only. `GET /v1/jwks` is the public key. Rotation puts the previous public PEM in `AUTHVORA_JWT_PREVIOUS_PUBLIC_KEYS`. Prefix `kid:<old-id>:` when that key used `AUTHVORA_JWT_KEY_ID`. Changing the algorithm rejects the other algorithm's tokens. Production doctor fails with `JWT_KEY_MISSING` or `JWT_KEY_INVALID`. Doctor JSON shows `jwtAlg` and `jwtKid` and never the PEM.
- When `totp` is on, set `AUTHVORA_TOTP_PEPPER` the same way.
- When `webhooks` is on, set `AUTHVORA_WEBHOOK_ENCRYPTION_KEY` the same way. Keep `AUTHVORA_WEBHOOKS_ALLOW_LOOPBACK` unset or `false`.
- Do not log the JWT secret, the Ed25519 private key, the TOTP pepper, the webhook key, OAuth client secrets, the Apple private key, refresh tokens, OTP codes, or `avk_` API keys.
- Doctor JSON uses `redactConfig`. SQLite file URLs are visible. Postgres and mysql URLs are `redacted`, including a database name that ends in `.sqlite`. A URL that contains a user or a password is `redacted`. Secrets appear only as `hasJwtSecret`, `hasTotpPepper`, and `hasWebhookEncryptionKey`.

## Database

- Run `authvora migrate` on deploy before new servers accept traffic. Do not rely on `autoMigrate`.
- Prefer Postgres or MySQL when more than one process writes. SQLite file databases use WAL and one host.
- Install `pg` or `mysql2` when the URL needs that driver. `better-sqlite3` is preferred over `node:sqlite`.

## Login

- Enable `login-abuse-protection`. Doctor warns `LOGIN_ABUSE_DISABLED` when it is off.
- Leave bcrypt cost at 12 or higher. Test mode is the only mode that may use a lower cost. Measured login cost is in [performance](../performance.md). `passwordHash` stays `bcrypt` unless the host sets `argon2id` and installs `@node-rs/argon2`. Outside test mode Argon2id memory is at least 19 MiB and time is at least 2.
- Browser apps use `authMode: 'cookie'` or `both`, HttpOnly cookies, and `X-Authvora-CSRF`. Do not put access tokens in `localStorage`.
- Keep `AUTHVORA_SKIP_EMAIL_VERIFICATION` and `AUTHVORA_LOG_AUTH_EMAILS_TO_CONSOLE` off. Production refuses both at startup.
- Pass `sendMail` from the host when email verification, password reset, or email OTP is enabled. The CLI warns `MAIL_ADAPTER_MISSING` because it cannot see that hook. `auth.doctor()` in the server reports `MAIL_ADAPTER_READY`.

## Methods and features

- `AUTHVORA_LOGIN_METHODS` lists only methods whose features are enabled and whose credentials are set. Doctor errors with `OAUTH_CREDENTIALS_MISSING` or `WEBAUTHN_RP_MISSING` when a listed method is incomplete.
- Set `AUTHVORA_WEBAUTHN_RP_ID` and `AUTHVORA_WEBAUTHN_ORIGIN` explicitly when passkeys are listed. A derived pair warns `WEBAUTHN_RP_DERIVED`.
- OAuth redirect and return URLs in production should be `https://`.
- `features enable --apply` migrates. `features disable --apply` is rejected and does not drop tables. Remove the id from `AUTHVORA_FEATURES` after the plan says `blocked` is false. `--features` replaces `AUTHVORA_FEATURES` for that command.

## Webhooks and MCP

- Create endpoints with an `https://` URL. Private and metadata addresses are rejected.
- Verify inbound signatures on the consumer with `verifyWebhookSignature`. AuthVora signs the body it sends.
- Set `AUTHVORA_MCP_PUBLIC_BASE_URL` when `mcp-oauth` is on and the public origin is not the request origin. Doctor warns `MCP_PUBLIC_BASE_MISSING` when it is unset.
