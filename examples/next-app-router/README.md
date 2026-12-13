# Next.js App Router

AuthVora does not publish a Next package. Copy `route.ts` to `app/auth/[[...path]]/route.ts` and return the Web Response unchanged.

## Env

```bash
AUTHVORA_DATABASE_URL=sqlite:./authvora.sqlite
AUTHVORA_JWT_SECRET=replace-with-at-least-32-random-characters
AUTHVORA_FEATURES=
AUTHVORA_LOGIN_METHODS=password
AUTHVORA_AUTH_MODE=cookie
```

Replace the JWT sample before production. Doctor treats that sample as a weak secret.

Cookie mode is the usual browser choice. Send `X-Authvora-CSRF` on mutating `/v1` routes. Pass `sendMail` when email verification, password reset, or email OTP is enabled.

## Mount

`route.ts` exports `GET`, `POST`, `PATCH`, `PUT`, and `DELETE`. The first call runs `migrate()`. `autoMigrate` stays false.

This example sets `basePath: '/auth'` so a catch-all at `app/auth/[[...path]]` receives `/auth/v1/...` and the handler sees `/v1/...`.

## Migrate and doctor

```bash
authvora migrate
authvora doctor --json
```

Run doctor before serving traffic. Its JSON redacts secrets.

## Check

```bash
AUTHVORA_DATABASE_URL=sqlite::memory: AUTHVORA_MODE=test node --experimental-strip-types examples/next-app-router/server.ts --check
```

`pnpm typecheck` includes `route.ts` and `server.ts`. The check calls `GET /auth/v1/login-methods`.
