# Events

`onEvent` receives objects with `schemaVersion: 1`. Payloads carry ids and the event name. They do not carry tokens, password hashes, or the JWT secret.

| Event | When | Extra fields |
| --- | --- | --- |
| `user.created` | Signup committed | `email` |
| `user.updated` | Profile committed | `fields` |
| `session.created` | Signup, login, or `sessions.create` | `sessionId` |
| `session.refreshed` | Refresh rotated | `sessionId` |
| `session.revoked` | Logout, refresh reuse, revoke, or password change | `sessionId` when one session, `reason` |

`reason` is `logout`, `refresh_reuse`, `revoke`, `revoke_all`, or `password_changed`.

The same facts are stored in `authvora_audit_logs`. HTTP webhook delivery is the `webhooks` feature and is not implemented. Unknown event names should be ignored by hosts. Removing a field requires a new `schemaVersion`.
