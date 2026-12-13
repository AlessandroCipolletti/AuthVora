# Testing

`authvora/testing` runs without Docker or the network. Use it in host tests and in `pnpm run recipes`.

```ts
import { createAuthvoraHandler } from 'authvora/http'
import { createCookieJar, createTestContext, totpCode } from 'authvora/testing'

const { authvora, mailer, oauth, webauthn } = createTestContext()
const handler = createAuthvoraHandler({ authvora })
const jar = createCookieJar()
```

`createTestContext()` opens `sqlite::memory:` with `mode: 'test'` and `autoMigrate: true`. It returns that instance plus `mailer`, `oauth`, `webauthn`, and `totpCode`. `sendMail` is already wired to the mailer. Password login is the only method. Close with `authvora.close()`.

Use the same fakes on their own when a test needs other features:

- `createFakeMailer()` records verification, reset, email OTP, and invite messages. Assert the code, then discard the mailer. Do not log the token.
- `createFakeOAuth()` answers Google, Facebook, GitHub, and Apple. Pass `transport: fake.transport`. Production rejects that transport.
- `createFakeWebAuthn({ origin })` signs passkey ceremonies. The origin must match `AUTHVORA_WEBAUTHN_ORIGIN`.
- `totpCode(base32Secret, now, windowStep)` returns the current authenticator code.

`mode: 'test'` is the only mode that accepts a short JWT secret. Do not use it in production. `pnpm run recipes` covers password signup, email verification, password reset, login-method discovery, each OAuth provider, passkeys, TOTP, email OTP, tenant invite, API key export, admin search, lockout, cookie CSRF, MCP loopback, webhook delivery, and import. SQLite is what CI always runs.
