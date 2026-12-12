# ADR 0014: Events and HTTP webhooks

## Status

Accepted. Date: 2026-12-12.

## Context

Hosts need a stable audit stream, and some hosts need HTTP delivery to their own consumers. In-process callbacks are not enough for a process that restarts mid-send. Filevora already versions webhook bodies and signs them. AuthVora uses the same envelope ideas with AuthVora event names and a database outbox, because Redis is not required ([ADR 0011](0011-login-abuse.md)).

## Decision

### In-process events

Every hook payload and every outbox row uses `schemaVersion: 1`. The host subscribes with `onEvent` ([ADR 0007](0007-host-hooks.md)).

Stable names:

- `user.created`, `user.updated`, `user.disabled`, `user.soft_deleted`, `user.hard_deleted`
- `session.created`, `session.refreshed`, `session.revoked`
- `email.verified`, `password.changed`, `password.reset_requested`
- `oauth.linked`, `oauth.unlinked`
- `passkey.registered`, `passkey.removed`, `passkey.authenticated`
- `totp.enrolled`, `totp.disabled`, `mfa.challenged`, `mfa.verified`
- `email_otp.requested`, `email_otp.verified`
- `tenant.created`, `tenant.renamed`, `tenant.founder_transferred`
- `member.added`, `member.removed`, `member.role_changed`
- `invite.created`, `invite.accepted`, `invite.revoked`, `invite.expired`
- `api_key.rotated`
- `mcp.client_registered`, `mcp.token_issued`, `mcp.token_revoked`
- `webhook.delivered`, `webhook.failed`

Payloads carry ids and the event facts. They do not carry raw tokens, OTP codes, TOTP secrets, password hashes, or API key secrets.

Minor releases may add optional fields and new event names. Consumers ignore unknown fields and unknown names. Removing a field, renaming one, or changing the signature scheme requires a new `schemaVersion` and a major release ([ADR 0010](0010-stability-semver.md)).

### HTTP webhooks

Feature `webhooks` enqueues a delivery for each `onEvent` that matches an endpoint filter.

- Body: `schemaVersion: 1`, `eventId`, `event`, `timestamp`, plus the event payload. `eventId` is minted once so retries stay idempotent.
- Headers: `X-Authvora-Signature: sha256=<hex>`, `X-Authvora-Timestamp`, `X-Authvora-Event`.
- The signature is HMAC-SHA256 over the UTF-8 string of the timestamp, a period, and the raw body, keyed by the endpoint secret and hex-encoded. `verifyWebhookSignature` (exported from `authvora/server`) compares that MAC in constant time. It rejects a bad signature and a timestamp more than **5 minutes** from the verifier clock. The skew window is configurable.
- The endpoint secret is shown once and stored with **AES-256-GCM** so later deliveries can be signed. A one-way hash cannot sign. The key is `AUTHVORA_WEBHOOK_ENCRYPTION_KEY`, not `AUTHVORA_JWT_SECRET`. Doctor errors in production when `webhooks` is enabled and that key is missing or weak. Doctor and logs redact the endpoint secret.
- Retries use exponential backoff in `authvora_webhook_deliveries`. Delivery runs via `authvora webhooks deliver` and an optional in-process poller (`webhooks.autoDeliver`). No Redis.
- Endpoint URLs pass SSRF checks: block private and metadata addresses unless `AUTHVORA_WEBHOOKS_ALLOW_LOOPBACK` is set for local development.
- JSON Schema ships at `packages/authvora/schemas/webhook-body.schema.json` when the feature is implemented.

## Consequences

- Core records the event even when `webhooks` is off, through `onEvent` and the audit path the feature registry assigns. HTTP delivery is the optional feature.
- Tests must reject a bad signature, a stale timestamp, a private URL, and a replayed delivery with the same `eventId`.
