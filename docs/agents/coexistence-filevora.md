# AuthVora and Filevora

Scope is [ADR 0002](../../adr/0002-scope-split.md).

AuthVora does not import Filevora. Filevora does not import AuthVora. A host may install both.

- Packages and binaries stay separate: `authvora` and `filevora`.
- Environment prefixes stay separate: `AUTHVORA_*` and `FILEVORA_*` (Filevora also uses `REDIS_URL`). AuthVora does not require Redis.
- The same database URL is allowed. AuthVora migrates `authvora_*` tables. Filevora migrates `filevora_*` tables. Each SDK uses its own migration command. Neither migrates on package import.
- Mount each HTTP handler on its own prefix.
- Filevora's `tenantId` is the host's file owner. AuthVora's tenant id is the usual value to pass. AuthVora does not read or write `filevora_*` rows.
- The host authenticates with AuthVora, then passes the user id and tenant id into Filevora's `authenticate` callback. Do not trust those ids from a browser body.
- Do not share signing secrets or webhook secrets between the two SDKs. Webhook envelopes are both `schemaVersion: 1` and are not interchangeable. AuthVora signs `X-Authvora-Signature`. Filevora signs its own headers.

Uploads, processing, and delivery stay in Filevora. They are not AuthVora features.
