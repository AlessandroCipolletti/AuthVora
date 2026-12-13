# Testing

`authvora/testing` runs without Docker or the network. Use it in host tests and in `pnpm run recipes`.

```ts
import { createAuthvora } from 'authvora/server'
import { createAuthvoraHandler } from 'authvora/http'
import { createFakeMailer, createFakeOAuth, createFakeWebAuthn, totpCode } from 'authvora/testing'

const authvora = createAuthvora({
  storage: { databaseUrl: 'sqlite::memory:' },
  autoMigrate: true,
  mode: 'test',
  featureEnv: null,
  jwtSecret: 'test-secret-test-secret-test-secret',
  bcryptCost: 4,
})
```

- `createFakeMailer()` records verification, reset, email OTP, and invite messages. Assert the code, then discard the mailer. Do not log the token.
- `createFakeOAuth()` answers Google, Facebook, GitHub, and Apple. Pass `transport: fake.transport`. Production rejects that transport.
- `createFakeWebAuthn({ origin })` signs passkey ceremonies. The origin must match `AUTHVORA_WEBAUTHN_ORIGIN`.
- `totpCode(base32Secret, now, windowStep)` returns the current authenticator code.

`mode: 'test'` is the only mode that accepts a short JWT secret. Do not use it in production. `pnpm run recipes` covers password signup, email verification, password reset, login-method discovery, each OAuth provider, passkeys, TOTP, email OTP, tenant invite, API key export, admin search, lockout, cookie CSRF, MCP loopback, webhook delivery, and import. SQLite is what CI always runs.
