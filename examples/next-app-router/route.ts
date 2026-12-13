import { createAuthvora } from 'authvora/server'
import { createAuthvoraHandler } from 'authvora/http'

const databaseUrl = process.env.AUTHVORA_DATABASE_URL ?? 'sqlite:./authvora.sqlite'

let pending: Promise<(request: Request) => Promise<Response>> | undefined
let closeOpened: (() => Promise<void>) | undefined

async function boot(): Promise<(request: Request) => Promise<Response>> {
  const authvora = createAuthvora({
    storage: { databaseUrl },
    jwtSecret: process.env.AUTHVORA_JWT_SECRET,
    features: process.env.AUTHVORA_FEATURES,
    featureEnv: null,
    autoMigrate: false,
  })
  await authvora.migrate()
  closeOpened = () => authvora.close()
  return createAuthvoraHandler({ authvora, basePath: '/auth' })
}

export async function closeExample(): Promise<void> {
  const close = closeOpened
  closeOpened = undefined
  pending = undefined
  if (close) await close()
}

function ready(): Promise<(request: Request) => Promise<Response>> {
  pending ??= boot()
  return pending
}

/** Drop these exports into `app/auth/[[...path]]/route.ts`. Return the Web Response unchanged. */
export async function GET(request: Request): Promise<Response> {
  const handler = await ready()
  return handler(request)
}

export async function POST(request: Request): Promise<Response> {
  return GET(request)
}

export async function PATCH(request: Request): Promise<Response> {
  return GET(request)
}

export async function PUT(request: Request): Promise<Response> {
  return GET(request)
}

export async function DELETE(request: Request): Promise<Response> {
  return GET(request)
}
