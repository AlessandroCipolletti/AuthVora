# Events

`onEvent` receives objects with `schemaVersion: 1`. Payloads carry ids and the event name. They do not carry tokens, password hashes, or the JWT secret.

| Event | When | Extra fields |
| --- | --- | --- |
| `user.created` | Password or OAuth signup committed | `email` |
| `user.updated` | Profile committed | `fields` |
| `session.created` | Signup, login, OAuth exchange, email confirm, or `sessions.create` | `sessionId` |
| `session.refreshed` | Refresh rotated | `sessionId` |
| `session.revoked` | Logout, refresh reuse, revoke, password change, or password reset | `sessionId` when one session, `reason` |
| `password.changed` | Password change or a successful reset | — |
| `email.verified` | First successful email confirm | — |
| `password.reset_requested` | A reset link was stored for an account | — |
| `oauth.linked` | An OAuth identity row was inserted | `provider` |
| `oauth.unlinked` | An OAuth identity row was removed | `provider` |

`reason` is `logout`, `refresh_reuse`, `revoke`, `revoke_all`, `password_changed`, or `password_reset`. `password.reset_requested` and `email.verified` are emitted only when those features are enabled. The payloads do not include verification or reset tokens.

`provider` is `google`, `facebook`, `github`, or `apple`. OAuth events do not include the provider subject or tokens.

The same facts are stored in `authvora_audit_logs`. HTTP webhook delivery is the `webhooks` feature and is not implemented. Unknown event names should be ignored by hosts. Removing a field requires a new `schemaVersion`.
