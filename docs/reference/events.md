# Events

`onEvent` receives objects with `schemaVersion: 1`. Payloads carry ids and the event name. They do not carry tokens, password hashes, or the JWT secret.

| Event | When | Extra fields |
| --- | --- | --- |
| `user.created` | Password, OAuth, passkey, or email OTP signup committed | `email` |
| `user.updated` | Profile committed | `fields` |
| `session.created` | Signup, login, OAuth exchange, email confirm, or `sessions.create` | `sessionId` |
| `session.refreshed` | Refresh rotated | `sessionId` |
| `session.revoked` | Logout, refresh reuse, revoke, password change, or password reset | `sessionId` when one session, `reason` |
| `password.changed` | Password change or a successful reset | — |
| `email.verified` | First successful email confirm | — |
| `password.reset_requested` | A reset link was stored for an account | — |
| `oauth.linked` | An OAuth identity row was inserted | `provider` |
| `oauth.unlinked` | An OAuth identity row was removed | `provider` |
| `passkey.registered` | A passkey was stored | — |
| `passkey.authenticated` | A passkey ceremony succeeded | `reason: 'step_up'` when the caller already had a session |
| `passkey.removed` | A passkey was deleted | — |
| `totp.enrolled` | A TOTP secret became active | — |
| `totp.disabled` | TOTP and its recovery codes were removed | — |
| `mfa.challenged` | A primary login stopped for TOTP | `reason` is `enroll` or `verify` |
| `mfa.verified` | TOTP or a recovery code finished the challenge | — |
| `email_otp.requested` | A sign-in code was stored for an existing user | `email` |
| `email_otp.verified` | An email sign-in code was accepted | `email` |

`reason` is `logout`, `refresh_reuse`, `revoke`, `revoke_all`, `password_changed`, or `password_reset`. `password.reset_requested` and `email.verified` are emitted only when those features are enabled. The payloads do not include verification tokens, reset tokens, email OTP codes, TOTP secrets, recovery codes, or `mfaToken` values. A primary login that still needs TOTP emits `mfa.challenged` and does not emit `session.created` until verify or enroll confirm.

`provider` is `google`, `facebook`, `github`, or `apple`. OAuth events do not include the provider subject or tokens.

The same facts are stored in `authvora_audit_logs`. HTTP webhook delivery is the `webhooks` feature and is not implemented. Unknown event names should be ignored by hosts. Removing a field requires a new `schemaVersion`.
