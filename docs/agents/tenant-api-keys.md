# Tenant API keys

Feature `tenant-api-keys` is `tested`. Enable it with `features: ['tenancy', 'tenant-api-keys']`. It requires `tenancy`. There is no `AUTHVORA_*` env key.

One key exists per tenant. Rotate replaces it. The plaintext is returned once. The database stores a 12-character prefix and the SHA-256 hash of the full key. The key starts with `avk_`.

## Who can rotate

Only an owner can rotate or read the metadata. The founder counts as an owner. A member receives `TENANT_FORBIDDEN`. An unknown tenant is `TENANT_NOT_FOUND`.

`POST /v1/tenants/:id/api-keys/rotate` returns `{ hasKey: true, prefix, createdAt, rotatedAt, apiKey }`. `createdAt` stays on later rotations. `rotatedAt` changes. `GET /v1/tenants/:id/api-keys` returns `{ hasKey, prefix, createdAt, rotatedAt }` and never `apiKey`. Before the first rotate, `hasKey` is false and the other fields are null.

`apiKeys.verify(raw)` returns `{ tenantId, founderUserId }` for the current founder. A wrong, empty, or reused previous key is `INVALID_API_KEY`. A matching key whose founder is disabled, deleted, or blacklisted is `ACCOUNT_DISABLED`. Compare is constant-time. The error text does not include the key.

`api_key.rotated` is stored in `authvora_audit_logs` and sent to `onEvent`. The payload is the tenant id. It does not include the key or the hash. The hook runs after the hash is stored. If it throws, the caller receives that error, not a database failure, and does not receive the plaintext. Rotate again to issue a new one.

Cookie and `both` mutations require `X-Authvora-CSRF`. `GET` does not. The feature off response is `FEATURE_DISABLED` (404).

## Stop

- Do not log the plaintext key, and do not put it on events.
- Do not store a second key for the same tenant.
- Do not treat the prefix as a secret, and do not treat it as proof. Verify the hash.
