# AuthVora and Payvora

AuthVora and Payvora stay separate packages. Scope is [ADR 0002](../../adr/0002-scope-split.md). Tenant mapping is [ADR 0003](../../adr/0003-tenant-naming.md).

AuthVora does not import Payvora. Payvora does not import AuthVora. A host may install both.

- Packages and binaries stay separate: `authvora` and `payvora`.
- Environment prefixes stay separate: `AUTHVORA_*` and `PAYVORA_*`.
- The same database URL is allowed. AuthVora migrates `authvora_*` tables. Payvora migrates `payvora_*` tables. Each SDK uses its own migration command. Neither migrates on package import. `authvora import` writes AuthVora rows only.
- Mount each HTTP handler on its own prefix.
- Recommended billing link: Payvora `accountId` equals the AuthVora `tenantId`. The host calls Payvora. `toPayvoraAuthenticate` from `authvora/server` maps `{ user, tenantId, role, isFounder }` to `{ accountId, isOwner, isAdmin }`. `isOwner` is the tenant owner or the founder. `isAdmin` is `user.isAdmin` only. It is not a Payvora client.
- `transferFounder` does not call Payvora. The host may do that in `onFounderTransferred`.
- Do not share JWT secrets, webhook secrets, or API key secrets between the two SDKs.

Plans, Stripe, credits, trials, and checkout stay in Payvora. They are not AuthVora features.
