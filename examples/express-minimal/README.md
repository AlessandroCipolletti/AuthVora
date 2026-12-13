# Express

AuthVora does not publish an Express package. `server.ts` exports middleware with the Express `(req, res, next)` shape and uses Node's HTTP types, so this folder typechecks without installing Express.

## Env

```bash
AUTHVORA_DATABASE_URL=sqlite:./authvora.sqlite
AUTHVORA_JWT_SECRET=replace-with-at-least-32-random-characters
AUTHVORA_FEATURES=
AUTHVORA_LOGIN_METHODS=password
AUTHVORA_AUTH_MODE=bearer
```

Replace the JWT sample before production. Doctor treats that sample as a weak secret.

Pass `sendMail` when email verification, password reset, or email OTP is enabled.

## Mount

```ts
import express from 'express'
import { boot } from './server.ts'

const { middleware } = await boot()
const app = express()
app.use(middleware)
```

`boot()` calls `migrate()` and builds `createAuthvoraHandler`. Set `basePath: '/auth'` on the handler when Express strips a mount path that is not `/`.

Cookie mode still needs `X-Authvora-CSRF` on mutating `/v1` routes.

## Migrate and doctor

```bash
authvora migrate
authvora doctor --json
```

## Check

```bash
AUTHVORA_DATABASE_URL=sqlite::memory: AUTHVORA_MODE=test node --experimental-strip-types examples/express-minimal/server.ts --check
```

`pnpm typecheck` includes this file. The check listens on a random port and reads `GET /v1/login-methods`.
