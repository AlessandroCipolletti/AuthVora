# Import existing users

Generic cutover for a host that already stores users and organizations. AuthVora's API noun is **tenant**. The host may keep saying workspace or organization in its own UI. This guide names no application.

`authvora_*` tables may live in the same database URL as the host tables. Migrate AuthVora first. Import does not migrate and does not read host tables by itself. The host exports JSON or NDJSON and passes `--file`.

```text
authvora migrate
authvora import users --file users.json
authvora import tenants --file tenants.json
authvora import members --file members.json
```

Enable `tenancy` before tenants and members. Enable one `oauth-*` feature before identity rows. Details and rejections: [Import](../agents/import.md).

## Users

| Host column | AuthVora JSON | Column |
| --- | --- | --- |
| User id | `id` | `authvora_users.id` |
| Email | `email` | `authvora_users.email` (trimmed, lowercased) |
| Given name | `firstName` | `first_name` |
| Family name | `lastName` | `last_name` |
| Locale | `preferredLanguage` | `preferred_language` |
| Terms time | `termsAcceptedAt` | `terms_accepted_at` |
| Verified time | `emailVerifiedAt` | `email_verified_at` |
| Disabled, deleted, blocked, admin | `disabled`, `deletedAt`, `blacklisted`, `isAdmin` | matching columns |
| bcrypt or Argon2id hash | `passwords[].passwordHash` or `passwordHash` | `authvora_user_passwords.password_hash` |
| Current hash | `passwords[].active: true` | `active = 1` |
| Provider account | `oauthIdentities[].provider` and `subject` | `authvora_oauth_identities` |

Do not export a plaintext password. AuthVora will not hash it. A bcrypt (`$2a$`, `$2b$`, `$2y$`) or Argon2id (`$argon2id$`) string is stored as given. Do not export a session, refresh token, access token, verification token, or reset token. The file is rejected.

```json
{
  "id": "11111111-1111-4111-8111-111111111111",
  "email": "ada@example.com",
  "passwords": [{ "passwordHash": "$2b$12$...", "active": true }]
}
```

## Tenants

Map the host organization id onto the tenant id so product foreign keys stay valid.

| Host column | AuthVora JSON | Column |
| --- | --- | --- |
| Organization id | `id` | `authvora_tenants.id` |
| Display name | `name` | `name` (1–80 characters) |
| Founder user id | `founderUserId` | `founder_user_id` |

The founder must already be an imported user. Import does not create the founder membership. Include that row in the members file, usually as `owner`.

## Members

| Host column | AuthVora JSON | Column |
| --- | --- | --- |
| Membership id | `id` | `authvora_tenant_members.id` |
| Organization id | `tenantId` | `tenant_id` |
| User id | `userId` | `user_id` |
| Role | `role` | `owner` or `member` |

The pair `(tenantId, userId)` is unique. A second import updates the role and keeps the existing membership id.

## Sessions

Do not import sessions. After cutover, users sign in again. HttpOnly cookies and hashed tokens start from that login. During a dual-read window the host may still accept its legacy cookie until it expires, and accept an AuthVora session for new requests. AuthVora does not read the legacy cookie.

## Idempotency

Running the same file again is an update, not a duplicate. The same email with a different user id is `EMAIL_IN_USE`. A provider subject that already belongs to someone else is `OAUTH_IDENTITY_IN_USE`.

Rotate invite tokens and API keys in AuthVora after cutover. Those secrets are not imported.
