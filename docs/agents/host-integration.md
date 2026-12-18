# Host integration

Password signup, login, email verification, password reset, email change, Google, Facebook, GitHub, and Apple sign-in, passkeys, TOTP, email OTP, tenancy, tenant API keys, account lifecycle, admin user search, login abuse protection, MCP OAuth, and signed webhooks are implemented. Do not invent those flows in the host. Enable a feature when it is `tested` in [capabilities.json](capabilities.json). Email verification is [email-verification.md](email-verification.md). Password reset is [password-reset.md](password-reset.md). Email change is [email-change.md](email-change.md). OAuth is [oauth.md](oauth.md). Login methods are [login-methods.md](login-methods.md). Passkeys are [passkeys.md](passkeys.md). TOTP is [totp.md](totp.md). Email OTP is [email-otp.md](email-otp.md). Tenancy is [tenancy.md](tenancy.md). Tenant API keys are [tenant-api-keys.md](tenant-api-keys.md). Account lifecycle is [account-lifecycle.md](account-lifecycle.md). Admin search is [admin-users.md](admin-users.md). Login abuse is [login-abuse.md](login-abuse.md). MCP OAuth is [mcp.md](mcp.md). Webhooks are [webhooks.md](webhooks.md). Auth modes are [auth-modes.md](auth-modes.md).

Migrate before the first signup. Importing the package does not migrate. See [Storage and migrations](../guides/storage-and-migrations.md).

## Mount

```ts
import { createAuthvora } from 'authvora/server'
import { createAuthvoraHandler } from 'authvora/http'

const authvora = createAuthvora({
  storage: { databaseUrl: process.env.AUTHVORA_DATABASE_URL },
  jwtSecret: process.env.AUTHVORA_JWT_SECRET,
  autoMigrate: false,
})
await authvora.migrate()

export const authHandler = createAuthvoraHandler({ authvora })
```

Give the handler to the host's HTTP server as `(request: Request) => Promise<Response>`. `basePath` is an optional prefix, such as `/auth`, in front of `/v1/...`. `GET /v1/health` is public. It returns `{ ok, checks }` from doctor and omits config and secrets.

`AUTHVORA_JWT_SECRET` must be high entropy. Outside test mode, signup, login, refresh, and verify refuse a missing or weak secret. `authvora doctor` fails production on that secret and only warns in development. Test mode is the only mode that accepts a short secret, and it is not a production setting. Leave the algorithm at HS256 unless the host sets `jwtAlg` to `EdDSA` and supplies `AUTHVORA_JWT_PRIVATE_KEY` instead of the HMAC secret.

## Auth mode

`authMode` defaults to `bearer`.

| Mode | How the client authenticates | Cookies | CSRF |
| --- | --- | --- | --- |
| `bearer` | `Authorization: Bearer` or a JSON token field | None | Off |
| `cookie` | HttpOnly cookies | Access and refresh | `X-Authvora-CSRF` on mutating `/v1` routes, except `POST /v1/oauth/:provider/callback` |
| `both` | Bearer when `Authorization` is set, otherwise cookies | Set on signup, login, and refresh | Same header, except requests that already send `Authorization` |

Cookie flags are HttpOnly and `SameSite=Lax`. `Secure` is set for `https:` requests, for `X-Forwarded-Proto: https`, when `cookies.secure` or the handler `secure` option is true, and whenever `SameSite` is `None`. `SameSite=Strict` is `cookies.sameSite: 'Strict'`.

In `cookie` mode the JSON body does not include `accessToken` or `refreshToken`. Do not copy access tokens into `localStorage` or `sessionStorage`. Browser hosts should use `cookie`, not `bearer`. API and mobile clients stay on `bearer`.

The CSRF header can be any non-empty value, conventionally `1`. A cross-site HTML form cannot set it. The host still chooses CORS and must not reflect arbitrary `Origin` values on credentialed requests. `csrf: { enabled: false }` turns the check off. Leave it on for `cookie` and `both`. Bearer mode does not check the header. See [Auth modes](auth-modes.md).

## Signup and login

`requireAcceptedTerms` defaults to true. Signup then needs `acceptedTermsAndPrivacy: true`, which sets `termsAcceptedAt`. With email verification off, signup leaves `emailVerifiedAt` null and does not call `sendMail`. With the feature on, signup sends the verification message unless `skipEmailVerification` or `AUTHVORA_SKIP_EMAIL_VERIFICATION` is set.

`signupMode: 'inviteOnly'` rejects signup with `SIGNUP_INVITE_ONLY` until tenancy is on. With tenancy on, password signup accepts `inviteToken`. OAuth, email OTP, and passkey signup stay invite-only.

Unknown email and wrong password both return `INVALID_CREDENTIALS` and the same message. A correct password on a disabled, deleted, or blacklisted user returns `ACCOUNT_DISABLED`.

Session JSON is `{ accessToken, refreshToken, sessionId, user, tenantId, role }` plus fields from `enrichSession`. With tenancy off, `tenantId` and `role` stay null. With tenancy on, signup can select a personal tenant or an accepted invite. Product fields belong in `enrichSession`, not in the JWT. The role is not a JWT claim. `tid` is.

JWT claims are `sub`, `sid`, `use`, `iat`, `exp`, `jti`, optional `amr`, and optional `tid`. They do not include email, role, or profile. Verify loads the user from the database, so a disabled account fails even if the token has not expired.

Refresh rotates the refresh token. Presenting a refresh token that was already rotated revokes that session. Logout revokes the session for an unexpired access token whose hash is stored, or for an unexpired refresh token for that session. An expired token does not revoke. HTTP logout tries both tokens, then clears cookies. `users.changePassword` checks the current password, keeps the active hash plus a history (default 5 inactive), and revokes every session for that user.

`GET /v1/sessions` lists the caller's sessions and marks the current one. `DELETE /v1/sessions/:id` revokes one owned session. `DELETE /v1/sessions` revokes the others, and `?all=true` or `?all=1` includes the current session. Cookie and `both` deletes require `X-Authvora-CSRF`. The same methods exist on `sessions` for the host process. `ip` and `userAgent` come from `X-Forwarded-For` and `User-Agent`. `X-Forwarded-For` is used only when `trustProxy` is true. Overwrite that header at the edge before turning it on. The first entry is then the client IP for login abuse limits. The email counter stays on when the header is ignored. `X-Authvora-Session-Label` sets `label`.

## Hooks

| Hook | When |
| --- | --- |
| `onUserCreated` | After a committed signup |
| `onEvent` | After each committed identity, OAuth, passkey, TOTP, email OTP, tenancy, API key, account, or webhook lifecycle event. When `webhooks` is on, deliverable events are also written to the outbox |
| `enrichSession` | After signup, login, refresh, email confirm, or `sessions.create`. Return extra JSON fields. `accessToken`, `refreshToken`, `user`, and `sessionId` stay canonical |
| `onSessionIssued` | After enrichment, with the response the caller receives |
| `sendMail` | Verification, the confirmed notice, password reset, email OTP, and optional tenant invites |
| `onTenantCreated` | After a tenant commit. Requires `tenancy` |
| `onInviteAccepted` | After an invite creates a membership |
| `onMemberRemoved` | After a member row is deleted |
| `onFounderTransferred` | After the founder changes. The previous founder stays an owner until demoted. AuthVora does not call Payvora |
| `onUserDeleted` | After soft or hard delete commits. `{ user, mode }` is `soft` or `hard`. Cancel billing here |
| `canInviteMembers` | Before an invite is stored (`action: 'invite'`), and again on accept (`action: 'accept'`, with `inviteId`) while that invite is still pending. Only `true` allows it. `false` on accept revokes the invite |
| `resolveActiveTenant` | While a session is issued or refreshed. Return `null` to clear `tenantId` |
| `captchaVerify` | Before signup, password login, and email OTP request, when set. Return `false` for `INVALID_INPUT`. AuthVora does not ship a vendor |

`onEvent`, `onUserCreated`, `enrichSession`, and `onSessionIssued` run after the database commit. A throw from those hooks does not roll the user or session back. `sendMail` for a new verification message or a reset link runs in the same transaction as the token write. If it throws, that write rolls back. The confirmed notice runs after commit and a failure there does not undo confirm. Keep hooks from calling back into AuthVora. `sessions.create` trusts the host process: it mints a session for a user id and does not check a password.

## Config and env

Config on `createAuthvora` wins over the environment.

| Config | Env | Default |
| --- | --- | --- |
| `jwtSecret` | `AUTHVORA_JWT_SECRET` | unset. Required for HS256 outside test |
| `jwtAlg` | `AUTHVORA_JWT_ALG` | `HS256`. `EdDSA` uses an Ed25519 private key |
| `jwtPrivateKey` | `AUTHVORA_JWT_PRIVATE_KEY` | unset. PKCS8 PEM when `jwtAlg` is `EdDSA` |
| `jwtKeyId` | `AUTHVORA_JWT_KEY_ID` | derived from the public key |
| `jwtPreviousPublicKeys` | `AUTHVORA_JWT_PREVIOUS_PUBLIC_KEYS` | empty. Comma-separated public PEMs. They verify and do not sign. Prefix `kid:<id>:` when the retired key used an explicit id |
| `authMode` | `AUTHVORA_AUTH_MODE` | `bearer` |
| `signupMode` | `AUTHVORA_SIGNUP_MODE` | `open` |
| `requireAcceptedTerms` | `AUTHVORA_REQUIRE_ACCEPTED_TERMS` | `true` |
| `accessTtlSeconds` | `AUTHVORA_ACCESS_TTL_SECONDS` | 3600 |
| `refreshTtlSeconds` | `AUTHVORA_REFRESH_TTL_SECONDS` | 604800 |
| `bcryptCost` | `AUTHVORA_BCRYPT_COST` | 12, and at least 12 outside test |
| `passwordHash` | `AUTHVORA_PASSWORD_HASH` | `bcrypt`. `argon2id` needs optional `@node-rs/argon2` |
| `argon2.memoryKib` | — | 19456 outside test (19 MiB). Test mode defaults to 32 |
| `argon2.timeCost` | — | 2 outside test. Test mode defaults to 1 |
| `argon2.parallelism` | — | 1 |
| `passwordHistoryLimit` | `AUTHVORA_PASSWORD_HISTORY_LIMIT` | 5 |
| `passwordPolicy` | — | minimum 8 characters, one lowercase letter, and one uppercase letter or digit. Maximum 72 bytes for bcrypt and 256 bytes for Argon2id. A custom policy cannot exceed that ceiling |
| `cookies.accessName` | `AUTHVORA_COOKIE_ACCESS_NAME` | `authvora_access` |
| `cookies.refreshName` | `AUTHVORA_COOKIE_REFRESH_NAME` | `authvora_refresh` |
| `cookies.domain` | `AUTHVORA_COOKIE_DOMAIN` | unset |
| `cookies.sameSite` | `AUTHVORA_COOKIE_SAMESITE` | `Lax` |
| `cookies.secure` | `AUTHVORA_COOKIE_SECURE` | `auto` |
| `emailVerification.graceHours` | — | 24, when `email-verification` is on |
| `emailVerification.resendCooldownSeconds` | — | 60 |
| `emailVerification.tokenTtlHours` | — | 24 |
| `passwordReset.ttlSeconds` | — | 3600, when `password-reset` is on |
| `emailChange.ttlHours` | — | 24, when `email-change` is on |
| `emailChange.resendCooldownSeconds` | — | 60 |
| `skipEmailVerification` | `AUTHVORA_SKIP_EMAIL_VERIFICATION` | false. Rejected in production |
| `logAuthEmailsToConsole` | `AUTHVORA_LOG_AUTH_EMAILS_TO_CONSOLE` | false. Rejected in production. Prints the token |
| `webauthn.rpId` | `AUTHVORA_WEBAUTHN_RP_ID` | unset. Required when `passkey` is listed |
| `webauthn.origin` | `AUTHVORA_WEBAUTHN_ORIGIN` | unset. Must agree with the RP id in production |
| `webauthn.publicBaseUrl` | `AUTHVORA_PUBLIC_BASE_URL` | unset. Derives a missing RP id or origin and warns |
| `totpPolicy` | `AUTHVORA_TOTP_POLICY` | `optional` when `totp` is on, otherwise `off` |
| `totpPepper` | `AUTHVORA_TOTP_PEPPER` | unset. Required in production when `totp` is on |
| `emailOtpAllowSignup` | `AUTHVORA_EMAIL_OTP_ALLOW_SIGNUP` | false |
| `createPersonalTenantOnSignup` | — | true when `tenancy` is on. No env key |
| `loginAbuse.maxFailures` | `AUTHVORA_LOGIN_ABUSE_MAX_FAILURES` | 10, when `login-abuse-protection` is on |
| `loginAbuse.windowMinutes` | `AUTHVORA_LOGIN_ABUSE_WINDOW_MINUTES` | 15 |
| `mcp.scopes` | `AUTHVORA_MCP_SCOPES` | empty, when `mcp-oauth` is on. Passing `mcp` replaces the MCP env keys |
| `mcp.publicBaseUrl` | `AUTHVORA_MCP_PUBLIC_BASE_URL` | unset. Discovery falls back to the request origin |
| `mcp.loginUrl` | `AUTHVORA_MCP_LOGIN_URL` | unset. Required to authorize without a browser session |
| `mcp.redirectOrigins` | `AUTHVORA_MCP_REDIRECT_ORIGINS` | empty. Loopback client redirects stay allowed |
| `webhooks.encryptionKey` | `AUTHVORA_WEBHOOK_ENCRYPTION_KEY` | unset. Required to store an endpoint secret when `webhooks` is on |
| `webhooks.allowLoopback` | `AUTHVORA_WEBHOOKS_ALLOW_LOOPBACK` | false. Rejected in production when `webhooks` is on |
| `webhooks.autoDeliver` | — | false. In-process poller. No env key |
| `webhooks.pollIntervalMs` | — | 5000. Range 200–300000. No env key |

The refresh TTL must be longer than the access TTL. New password hashes follow `passwordHash` (default bcrypt). The database stores SHA-256 hashes of tokens, not the JWTs.

## CLI

`authvora inspect` reports the package manager and framework, and whether Payvora or Filevora is installed. It does not print secrets. `authvora init --dry-run` prints the file plan. `authvora init --apply` writes `authvora.host.example.ts`, `.env.authvora.example`, and `README.authvora.md`, and does not overwrite them unless `--force` is set. The sample JWT secret is weak. `authvora doctor --json` checks the database, the JWT secret or the EdDSA private key, the Argon2id package when that algorithm is selected in production, login methods, mail adapter, WebAuthn, and webhooks. `authvora manifest --json` prints capabilities. `--features` replaces `AUTHVORA_FEATURES` for that command. `features enable <id> --plan` lists tables and routes. `--apply` migrates. `features disable --apply` is rejected and does not drop tables.

Copy a mount from `examples/node-sqlite`, `examples/express-minimal`, `examples/nestjs-minimal`, or `examples/next-app-router`. The command reference is [CLI](../reference/cli.md).

## Stop

- Do not hand-roll JWT sessions, password hashing, or cookie auth for this host.
- Do not put access tokens in `localStorage` or `sessionStorage` when using cookie mode.
- Do not turn CSRF off for `cookie` or `both`. Bearer clients do not send `X-Authvora-CSRF`.
- Do not ship production login without `login-abuse-protection`. Doctor warns `LOGIN_ABUSE_DISABLED` when it is off.
- Do not log `AUTHVORA_JWT_SECRET`, `AUTHVORA_JWT_PRIVATE_KEY`, `AUTHVORA_WEBHOOK_ENCRYPTION_KEY`, the TOTP pepper, refresh tokens, OTP codes, endpoint secrets, or passwords. `redactConfig` reports `hasJwtSecret`, `jwtAlg`, `jwtKid`, `hasTotpPepper`, and `hasWebhookEncryptionKey`. It never includes a PEM.
- Do not treat `emailVerifiedAt: null` as a bug when `email-verification` is off. When it is on, null means the address is not confirmed yet.
- Do not hand-roll email verification, password reset, or email change. Those features are `tested`.
- Do not hand-roll Google, Facebook, GitHub, or Apple sign-in. Those features are `tested`.
- Do not hand-roll passkeys, TOTP, or email OTP. Those features are `tested`.
- Do not create organization or workspace tables. Use AuthVora tenancy. It is `tested`.
- Do not store a tenant API secret in the host database. Rotate it with AuthVora. The feature is `tested`.
- Do not hand-roll account disable, delete, or GDPR export. `account-lifecycle` is `tested`.
- Do not hand-roll platform-admin user search. `admin-users` is `tested`. It has no billing fields.
- Do not reimplement the MCP authorization server. `mcp-oauth` is `tested`.
- Do not hand-roll signed outbound webhooks. `webhooks` is `tested`. See [Webhooks](webhooks.md).
- Do not import legacy sessions or copy plaintext passwords into AuthVora. Preserve ids with `authvora import`. See [Import](import.md).
