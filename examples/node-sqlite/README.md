# node:http and SQLite

Minimal AuthVora host. No framework package. The database URL defaults to `sqlite:./authvora.sqlite`.

## Env

```bash
AUTHVORA_DATABASE_URL=sqlite:./authvora.sqlite
AUTHVORA_JWT_SECRET=replace-with-at-least-32-random-characters
AUTHVORA_FEATURES=
AUTHVORA_LOGIN_METHODS=password
AUTHVORA_AUTH_MODE=bearer
```

Replace the JWT sample before production. Doctor treats that sample as a weak secret.

Pass `sendMail` from the host when `email-verification`, `password-reset`, or `email-otp` is enabled. Browser hosts set `authMode` to `cookie` and send `X-Authvora-CSRF`.

## Mount

`server.ts` converts a Node request into a Web Request and calls `createAuthvoraHandler`. Copy that conversion, or run:

```bash
node --experimental-strip-types examples/node-sqlite/server.ts --listen
```

## Migrate and doctor

`start()` calls `authvora.migrate()` before it listens. `autoMigrate` stays false on import.

```bash
authvora migrate
authvora doctor --json
```

Doctor JSON redacts secrets. Run it before serving traffic.

## Check

Build the package, then:

```bash
AUTHVORA_DATABASE_URL=sqlite::memory: AUTHVORA_MODE=test node --experimental-strip-types examples/node-sqlite/server.ts --check
```

`pnpm typecheck` typechecks this file. It reads `GET /v1/login-methods` and expects `password`.
