import { createAuthvora } from 'authvora/server'
import { createAuthvoraHandler } from 'authvora/http'

const databaseUrl = process.env.AUTHVORA_DATABASE_URL ?? 'sqlite:./authvora.sqlite'

/**
 * Call `handle` from a Nest controller after the raw body is copied into a Web Request.
 * AuthVora does not publish a Nest package.
 */
export class AuthvoraController {
  readonly #handler: (request: Request) => Promise<Response>

  constructor(handler: (request: Request) => Promise<Response>) {
    this.#handler = handler
  }

  handle(request: Request): Promise<Response> {
    return this.#handler(request)
  }
}

export async function boot() {
  const authvora = createAuthvora({
    storage: { databaseUrl },
    jwtSecret: process.env.AUTHVORA_JWT_SECRET,
    features: process.env.AUTHVORA_FEATURES,
    featureEnv: null,
    autoMigrate: false,
  })
  await authvora.migrate()
  const handler = createAuthvoraHandler({ authvora })
  return { authvora, controller: new AuthvoraController(handler) }
}

async function check(): Promise<void> {
  const { authvora, controller } = await boot()
  try {
    const response = await controller.handle(new Request('http://127.0.0.1/v1/login-methods'))
    if (!response.ok) throw new Error(`Login methods failed with ${response.status}`)
    const body = await response.json() as { methods?: string[] }
    if (!body.methods?.includes('password')) throw new Error('Password was not listed')
    console.log(JSON.stringify({ ok: true, example: 'nestjs-minimal' }))
  } finally {
    await authvora.close()
  }
}

const checking = process.argv.includes('--check')

if (checking) {
  await check()
} else {
  console.log('Pass --check. Call AuthvoraController.handle from a Nest controller. See README.md.')
}
