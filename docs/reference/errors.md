# Errors

AuthVora throws `AuthvoraError` with a stable `code`, a short `message`, and optional `details`. HTTP responses are `{ code, message }` and, for `PASSWORD_TOO_WEAK`, `missing`. Messages do not include secrets, passwords, or tokens.

| Code | HTTP | When |
| --- | --- | --- |
| `INVALID_INPUT` | 400 | Malformed signup, profile, or JSON body |
| `PASSWORD_TOO_WEAK` | 400 | Signup or `changePassword` failed the server password policy. `details.missing` lists `minLength`, `maxLength` (more than 72 bytes for bcrypt, or 256 for Argon2id), `lowercase`, `uppercaseOrDigit`, or `policy` |
| `LEGAL_ACCEPTANCE_REQUIRED` | 400 | `requireAcceptedTerms` is true and `acceptedTermsAndPrivacy` is not true |
| `EMAIL_IN_USE` | 409 | Signup email is already registered. Comparison is case-insensitive. An unverified active address refreshes verification mail instead when that feature is on, verification is not skipped, and the password matches |
| `INVALID_CREDENTIALS` | 401 | Login email or password is wrong, including a disabled account with the wrong password, before an abuse lock. `changePassword` uses this code when the current password is wrong. Login uses one message for unknown email and wrong password |
| `ACCOUNT_DISABLED` | 403 | Correct password, a still-valid token, or a matching tenant API key whose current founder is disabled, deleted, or blacklisted |
| `SESSION_EXPIRED` | 401 | Missing, unsigned, expired, or wrong-use token |
| `SESSION_REVOKED` | 401 | Logged out, reused after rotation, or otherwise revoked |
| `LOGIN_METHOD_DISABLED` | 403 | The method is not listed, or an OAuth provider is listed without credentials |
| `LOGIN_METHOD_FEATURE_DISABLED` | 500 | A listed method or second factor requires a feature that is off |
| `SIGNUP_INVITE_ONLY` | 403 | `signupMode` is `inviteOnly` and password signup did not include a valid `inviteToken`. OAuth, email OTP, and passkey signup stay invite-only |
| `CSRF_FAILED` | 403 | Cookie or `both` mode mutation without `X-Authvora-CSRF`. Bearer mode does not return this for a missing header |
| `ACCOUNT_TEMPORARILY_LOCKED` | 429 | Password login after the abuse lock is active. `retryAfterSeconds` is on the error and the HTTP body, and HTTP sets `Retry-After`. A correct password does not mint a session |
| `RATE_LIMITED` | 429 | Email OTP verify or TOTP verify after the abuse lock is active, including a correct code. Same `retryAfterSeconds` and `Retry-After` behavior |
| `JWT_SECRET_MISSING` | 500 | Secret required to mint or read a token |
| `JWT_SECRET_WEAK` | 500 | Secret is short, low-entropy, or a known placeholder outside test mode |
| `JWT_KEY_MISSING` | 500 | EdDSA is selected and `AUTHVORA_JWT_PRIVATE_KEY` is not set |
| `JWT_KEY_INVALID` | 500 | EdDSA private key is not PKCS8 Ed25519, or a previous entry is not an Ed25519 public key |
| `MIGRATIONS_PENDING` | 503 | Identity method used before `migrate` |
| `INVALID_CONFIG` | 500 | Auth mode, TTL, bcrypt cost, password hash, or cookie settings are invalid. bcrypt cost below 12, and Argon2id below 19 MiB or time 2, are invalid outside test mode |
| `NOT_FOUND` | 404 | HTTP path is not mounted, or the session id is not one the caller can revoke |
| `INVALID_API_KEY` | 401 | Tenant API key is missing, malformed, or does not match the stored hash |
| `ADMIN_REQUIRED` | 403 | The caller is signed in and `isAdmin` is false |
| `USER_NOT_FOUND` | 404 | Admin get was asked for an unknown user id |
| `METHOD_NOT_ALLOWED` | 405 | Path exists with a different method |
| `NOT_IMPLEMENTED` | 501 | Unfinished entry points |
| `FEATURE_DISABLED` | 404 | Email verification, password reset, email change, passkeys, email OTP, TOTP, tenancy, tenant API keys, account lifecycle, admin search, MCP OAuth, or webhooks was called while that feature is off. A `PATCH /v1/me` body that contains `email` uses this code when `email-change` is off. TOTP enroll also returns this when policy is `off`. A signup `inviteToken` while tenancy is off uses this code |
| `WEBHOOK_URL_REJECTED` | 400 | The webhook URL is not an allowed public https target, or loopback was requested without the flag |
| `WEBHOOK_NOT_FOUND` | 404 | Webhook endpoint id is missing or unknown |
| `WEBHOOK_KEY_MISSING` | 500 | `webhooks` needs `AUTHVORA_WEBHOOK_ENCRYPTION_KEY` and it is unset |
| `WEBHOOK_KEY_WEAK` | 500 | That key is short, low-entropy, or a known placeholder outside test mode |
| `MCP_CLIENT_INVALID` | 400 | OAuth client is missing, unknown, or failed client authentication |
| `MCP_PKCE_INVALID` | 400 | PKCE method is not S256, or the verifier does not match. The authorization code stays usable |
| `MCP_GRANT_INVALID` | 400 | Authorization code or refresh token is missing, unknown, expired, consumed, or revoked |
| `MCP_GRANT_REUSED` | 400 | A rotated refresh token was presented again, including after that token's expiry. The refresh family was revoked |
| `EMAIL_NOT_VERIFIED_LOCKOUT` | 403 | `assertEmailVerificationUnlocked` saw an unverified user past the grace window. Verify itself does not throw this |
| `RESEND_COOLDOWN` | 429 | Verification mail was sent too recently. `retryAfterSeconds` is on the error and the HTTP body, and HTTP sets `Retry-After` |
| `INVALID_VERIFICATION_TOKEN` | 400 | Confirm token is missing, unknown, expired, or already used |
| `INVALID_RESET_TOKEN` | 400 | Reset token is missing, unknown, expired, or already used |
| `INVALID_EMAIL_CHANGE_TOKEN` | 400 | Email-change token is missing, unknown, expired, or already used |
| `EMAIL_SEND_FAILED` | 502 | `sendMail` threw during signup or resend. A throw during password-reset request is not returned; the generic success body is |
| `OAUTH_STATE_INVALID` | 400 | State is missing, unknown, expired, already used, or for another provider |
| `OAUTH_CODE_INVALID` | 400 | Exchange code or provider code is missing, unknown, or expired |
| `OAUTH_CODE_REUSED` | 400 | Exchange code was already used |
| `OAUTH_REDIRECT_MISMATCH` | 400 | `redirect_uri` is not an exact allowlist match, or the callback echoed a different redirect than the one stored with state |
| `OPEN_REDIRECT` | 400 | `returnUrl` is not an exact allowlist match, or an MCP client or continue-hook redirect is not loopback and not an allowlisted origin |
| `OAUTH_EMAIL_REQUIRED` | 400 | The provider did not return a usable email. GitHub requires one on every login |
| `OAUTH_EMAIL_IN_USE` | 409 | The email belongs to a user and the provider subject is new |
| `OAUTH_IDENTITY_IN_USE` | 409 | That provider subject is already linked to another user |
| `OAUTH_TOKEN_INVALID` | 401 | ID token or Facebook token check failed |
| `OAUTH_DENIED` | 400 | The provider returned an error on the callback |
| `OAUTH_PROVIDER_UNAVAILABLE` | 502 | The provider request failed. The response does not include the upstream body |
| `CANNOT_UNLINK_LAST_FACTOR` | 409 | Unlink or passkey delete would remove the last password, OAuth identity, passkey, or usable email OTP login |
| `WEBAUTHN_INVALID` | 400 | Passkey ceremony failed, including a wrong origin, RP id, signature, or sign counter |
| `TOTP_INVALID` | 401 | Authenticator code, recovery code, or `mfaToken` is wrong, expired, or the wrong purpose |
| `MFA_REQUIRED` | 401 | Primary login succeeded and TOTP still applies. Body includes `mfaToken`, `totpRequired`, and `enrollmentRequired`. The token is not an access token |
| `EMAIL_OTP_INVALID` | 400 | Email code is wrong, reused, or burned after 5 failures |
| `EMAIL_OTP_EXPIRED` | 400 | Email code is past its 5-minute lifetime |
| `TENANT_NOT_FOUND` | 404 | Tenant id is unknown |
| `TENANT_FORBIDDEN` | 403 | The caller cannot access this tenant, or the action needs an owner or the founder |
| `INVITE_INVALID` | 400 | Invite token is missing, unknown, revoked, accepted, or no longer the current hash |
| `INVITE_EXPIRED` | 400 | Invite is past its 48-hour lifetime |
| `INVITE_EMAIL_MISMATCH` | 403 | Invite email does not match this account. The invite stays pending |
| `INVITE_NOT_ALLOWED` | 403 | `canInviteMembers` did not return true |
| `ALREADY_MEMBER` | 409 | That email already belongs to a member |
| `CANNOT_REMOVE_OWNER` | 400 | An owner cannot be removed. Demote the member first. The founder stays an owner |
| `DATABASE_UNREACHABLE` | 503 | The database did not open, or a query failed. HTTP uses the message `Request failed.` An unexpected handler failure uses the same code with HTTP 500 |
| `MIGRATION_FAILED` | 500 | `migrate` or `autoMigrate` threw. HTTP uses the message `Request failed.` |
| `UNSUPPORTED_DATABASE` | 400 | The database URL scheme is not sqlite, postgres, postgresql, mysql, or mariadb, or a sqlite URL has no file path |
| `STORAGE_DRIVER_MISSING` | 500 | The optional database package is not installed: `better-sqlite3`, `pg`, or `mysql2` |
| `UNKNOWN_FEATURE` | 400 | The feature id is not in the registry |
| `UNSUPPORTED_FEATURE` | 400 | The id is `oauth-discord` or `saml-sso` |
| `FEATURE_DEPENDENCY_MISSING` | 400 | A selected feature requires another feature that is off. `tenant-api-keys` requires `tenancy` |

Import uses codes that already exist. `INVALID_INPUT` is a bad file, a session field, a plaintext password, a hash that is not bcrypt or Argon2id, or an OAuth row without a subject. `EMAIL_IN_USE` means that email belongs to a different id. `OAUTH_IDENTITY_IN_USE` means that provider subject belongs to another user. `FEATURE_DISABLED` means tenants, members, or OAuth identities need a feature that is off. `MIGRATIONS_PENDING` means `authvora migrate` has not created the tables. `TENANT_NOT_FOUND` means a membership names an unknown tenant. Import does not add error codes.

`authvora doctor` uses `JWT_SECRET_WEAK` and `JWT_SECRET_MISSING` as check codes for HS256. EdDSA uses `JWT_KEY_MISSING` and `JWT_KEY_INVALID`. Production doctor fails. Development doctor warns and still exits 0. Issuing a token fails in both development and production when the active key is missing or unusable.
