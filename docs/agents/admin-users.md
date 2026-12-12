# Admin users

Feature `admin-users` is `tested`. Enable it with `features: ['admin-users']`. There is no table and no `AUTHVORA_*` env key. The gate is `authvora_users.is_admin`, which the host sets in the database. AuthVora does not ship a promote-admin method.

`GET /v1/admin/users?q=&cursor=&limit=` and `admin.users.search(accessToken, { q, cursor, limit })` require a platform admin. Anyone else receives `ADMIN_REQUIRED` (403). A missing token is `SESSION_EXPIRED`.

`q` matches email, first name, last name, or id, case-insensitively. A blank query returns `{ users: [], nextCursor: null }`. `%` and `_` are literal. `limit` defaults to 20 and must be from 1 to 50. The cursor is opaque. Pass `nextCursor` back as `cursor` to read the next page. Order is `createdAt` descending, then id.

`GET /v1/admin/users/:id` and `admin.users.get` return the same user fields as `users.get`: profile, verification time, and the disabled, deleted, blacklist, and admin flags. There are no billing, plan, or payment fields. An unknown id is `USER_NOT_FOUND`.

The feature off response is `FEATURE_DISABLED` (404).

## Stop

- Do not add billing columns to this search.
- Do not treat a tenant owner as a platform admin. `isAdmin` is the only gate.
