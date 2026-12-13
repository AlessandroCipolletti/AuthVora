# NestJS

AuthVora does not publish a Nest package. Copy the raw Node request into a Web Request in a controller, then call `AuthvoraController.handle`.

## Env

```bash
AUTHVORA_DATABASE_URL=sqlite:./authvora.sqlite
AUTHVORA_JWT_SECRET=replace-with-at-least-32-random-characters
AUTHVORA_FEATURES=
AUTHVORA_LOGIN_METHODS=password
AUTHVORA_AUTH_MODE=bearer
```

Replace the JWT sample before production. Doctor treats that sample as a weak secret.

Pass `sendMail` when email verification, password reset, or email OTP is enabled. Do not parse JSON yourself before methods that need the raw body.

## Mount

```ts
const { controller } = await boot()

@Controller()
class AuthController {
  @All('*')
  handle(@Req() req: Request): Promise<Response> {
    return controller.handle(toWebRequest(req))
  }
}
```

`boot()` in `main.ts` calls `migrate()`. Keep `autoMigrate` false.

## Migrate and doctor

```bash
authvora migrate
authvora doctor --json
```

## Check

```bash
AUTHVORA_DATABASE_URL=sqlite::memory: AUTHVORA_MODE=test node --experimental-strip-types examples/nestjs-minimal/main.ts --check
```

`pnpm typecheck` includes this file. The check calls the controller with `GET /v1/login-methods`.
