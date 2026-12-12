# Webhooks

Feature `webhooks` is `tested`. Enable it with `features: ['webhooks']`. AuthVora stores endpoints and a delivery outbox in the host database, then POSTs a signed JSON body. Redis is not required.

Endpoints are deployment-wide. HTTP create, list, update, delete, and deliver require a platform admin (`isAdmin`). A tenant owner is not enough. In-process `auth.webhooks` methods trust the host process and do not take a user.

## Routes

| Method | Path | Success |
| --- | --- | --- |
| `GET` | `/v1/webhooks/endpoints` | 200 `{ endpoints }` |
| `POST` | `/v1/webhooks/endpoints` | 201 endpoint plus `secret` once |
| `PATCH` | `/v1/webhooks/endpoints/:id` | 200 endpoint, no secret |
| `DELETE` | `/v1/webhooks/endpoints/:id` | 200 `{ ok: true }` |
| `POST` | `/v1/webhooks/deliver` | 200 `{ delivered, failed, pending }` |

When the feature is off, these routes return `FEATURE_DISABLED` (404) before authentication. Cookie and `both` mutations require `X-Authvora-CSRF`. `GET` does not. Bearer mode does not. A missing endpoint is `WEBHOOK_NOT_FOUND`.

Create takes `{ url, events?, enabled? }`. An empty or omitted `events` list matches every deliverable event. `webhook.delivered` and `webhook.failed` are `INVALID_INPUT`. At most 50 endpoints. List and patch never return `secret`.

## Configuration

| Config | Env | Meaning |
| --- | --- | --- |
| `webhooks.encryptionKey` | `AUTHVORA_WEBHOOK_ENCRYPTION_KEY` | AES-256-GCM key for the endpoint secret. Not the JWT secret |
| `webhooks.allowLoopback` | `AUTHVORA_WEBHOOKS_ALLOW_LOOPBACK` | Allow `http://127.0.0.1`, `localhost`, and `::1`. Default false |
| `webhooks.autoDeliver` | — | In-process poller. Default false. No env key |
| `webhooks.pollIntervalMs` | — | Poller interval. Default 5000. Range 200–300000. No env key |

Passing `webhooks` replaces those environment variables, including `webhooks: {}`. Production with the feature on rejects `allowLoopback` at startup (`INVALID_CONFIG`). The loopback flag does not allow private, link-local, or metadata addresses.

A missing encryption key throws `WEBHOOK_KEY_MISSING` when an endpoint is created or a delivery is signed. Outside test mode a short or low-entropy key throws `WEBHOOK_KEY_WEAK`. Test mode accepts a weak non-empty key. Outside test mode, doctor errors in production and warns in development (`WEBHOOK_KEY_MISSING` or `WEBHOOK_KEY_WEAK`). A strong key is `WEBHOOK_KEY_OK`. Test mode skips that check.

`redactConfig` reports `webhooksAutoDeliver`, `webhooksAllowLoopback`, `hasWebhookEncryptionKey`, and `webhooksPollIntervalMs`. It never includes the encryption key or an endpoint secret. Unexpected error text redacts `awhsec_` plus 64 hex characters.

## Signature

`verifyWebhookSignature` is exported from `authvora/server`. It returns a boolean.

Headers on each POST:

- `X-Authvora-Signature`: `sha256=` plus lowercase hex HMAC-SHA256
- `X-Authvora-Timestamp`: unix seconds
- `X-Authvora-Event`: event name

The HMAC is over `timestamp + '.' + raw body`, using the header timestamp, not the ISO `timestamp` inside the JSON. Comparison is constant-time. A timestamp more than `toleranceSeconds` from now is rejected. The default is 300. A skew of exactly 300 seconds still verifies. Retries sign the stored body again with a new header timestamp.

The JSON body is `schemaVersion` 1, `eventId`, `event`, `timestamp`, `userId`, then the same optional fields as `onEvent` (`sessionId`, `reason`, `fields`, `email`, `provider`, `tenantId`, `targetUserId`, `inviteId`, `clientId`). The schema is `packages/authvora/schemas/webhook-body.schema.json`. It does not list `webhook.delivered` or `webhook.failed`.

## Delivery

`onEvent` writes one pending row per matching enabled endpoint after the auth commit. The same `eventId` is not inserted twice for one endpoint. `webhook.delivered` and `webhook.failed` are emitted in-process, with `endpointId` and `reason`, and are never queued.

`auth.webhooks.deliverDue()` and `authvora webhooks deliver` send due rows. `webhooks.autoDeliver` polls. A row is claimed as `sending` so two workers do not POST it together. A `sending` row older than 60 seconds returns to `pending`.

Success is HTTP 2xx. 408, 429, 5xx, 3xx, a missing status, and network errors retry. Other 4xx responses are permanent. Redirects are not followed. Backoff is `min(3600, 2 ** attempts)` seconds after the attempt count increases. The eighth failure is `failed`. A disabled endpoint is not called. Its pending rows stay pending and do not count as a failure. They send after the endpoint is enabled. A row already claimed when the endpoint is disabled is postponed 30 seconds and does not count as a failure. Each pass sends at most 25 rows. `last_error` is a generic sentence and does not include the URL or the response body.

The URL is checked at create, at update, and again at send. Only `http` and `https` are allowed, with no userinfo, and at most 2048 characters. Metadata hostnames are rejected before DNS. Decimal, octal, hex, and short IPv4 forms are decoded. IPv4-mapped IPv6 is checked as IPv4. Unspecified, loopback, private, carrier-grade NAT, link-local, multicast, and reserved addresses are blocked, including `169.254.169.254`. Every DNS answer must be allowed. The connection uses the address that was checked. A non-loopback URL must be `https`.

If the process stops after a successful POST and before the row is marked, the consumer can see the same `eventId` again. Dedupe on `eventId`.

The recipe `webhook-delivery` signs up against a loopback catcher and checks `verifyWebhookSignature`.

## Stop

- Do not log `AUTHVORA_WEBHOOK_ENCRYPTION_KEY` or an `awhsec_` secret.
- Do not set `AUTHVORA_WEBHOOKS_ALLOW_LOOPBACK` in production.
- Do not give webhook admin routes to a tenant owner. Endpoints receive events for the whole deployment.
- Do not subscribe an endpoint to `webhook.delivered` or `webhook.failed`.
- Do not add Redis for this outbox.
- Do not call back into AuthVora from `onEvent`.
