import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { createAuthvora } from 'authvora/server'
import { createAuthvoraHandler } from 'authvora/http'

const databaseUrl = process.env.AUTHVORA_DATABASE_URL ?? 'sqlite:./authvora.sqlite'

export type ExpressLikeMiddleware = (
  req: IncomingMessage,
  res: ServerResponse,
  next: (error?: unknown) => void,
) => void

function headersFrom(req: IncomingMessage): Headers {
  const headers = new Headers()
  for (const [key, value] of Object.entries(req.headers)) {
    if (value === undefined) continue
    if (Array.isArray(value)) {
      for (const item of value) headers.append(key, item)
    } else {
      headers.set(key, value)
    }
  }
  return headers
}

function toRequest(req: IncomingMessage): Promise<Request> {
  const host = req.headers.host ?? '127.0.0.1'
  const url = new URL(req.url ?? '/', `http://${host}`)
  const chunks: Buffer[] = []
  return new Promise((resolve, reject) => {
    req.on('data', (chunk: Buffer) => {
      chunks.push(Buffer.from(chunk))
    })
    req.on('end', () => {
      const method = req.method ?? 'GET'
      const body = Buffer.concat(chunks)
      resolve(new Request(url, {
        method,
        headers: headersFrom(req),
        body: method === 'GET' || method === 'HEAD' ? undefined : body,
      }))
    })
    req.on('error', reject)
  })
}

async function writeResponse(res: ServerResponse, response: Response): Promise<void> {
  res.statusCode = response.status
  const cookies = typeof response.headers.getSetCookie === 'function' ? response.headers.getSetCookie() : []
  response.headers.forEach((value, key) => {
    if (key.toLowerCase() === 'set-cookie') return
    res.setHeader(key, value)
  })
  if (cookies.length > 0) res.setHeader('set-cookie', cookies)
  res.end(Buffer.from(await response.arrayBuffer()))
}

/** Express middleware. Mount it on the auth prefix: `app.use(authvoraExpressMiddleware(handler))`. */
export function authvoraExpressMiddleware(handler: (request: Request) => Promise<Response>): ExpressLikeMiddleware {
  return (req, res, next) => {
    void toRequest(req).then((request) => handler(request)).then((response) => writeResponse(res, response)).catch((error: unknown) => {
      next(error)
    })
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
  return { authvora, handler, middleware: authvoraExpressMiddleware(handler) }
}

export async function start(port = Number(process.env.PORT ?? 8787)) {
  const mounted = await boot()
  const server = createServer((req, res) => {
    mounted.middleware(req, res, () => {
      if (!res.headersSent) res.statusCode = 500
      res.end()
    })
  })
  await new Promise<void>((resolve) => {
    server.listen(port, '127.0.0.1', () => resolve())
  })
  return { server, ...mounted }
}

async function check(): Promise<void> {
  const { server, authvora } = await start(0)
  try {
    const address = server.address()
    if (!address || typeof address === 'string') throw new Error('AuthVora example did not bind a port')
    const response = await fetch(`http://127.0.0.1:${address.port}/v1/login-methods`)
    if (!response.ok) throw new Error(`Login methods failed with ${response.status}`)
    const body = await response.json() as { methods?: string[] }
    if (!body.methods?.includes('password')) throw new Error('Password was not listed')
    console.log(JSON.stringify({ ok: true, example: 'express-minimal' }))
  } finally {
    await new Promise<void>((resolve, reject) => {
      server.close((error) => (error ? reject(error) : resolve()))
    })
    await authvora.close()
  }
}

const checking = process.argv.includes('--check')
const listening = process.argv.includes('--listen')

if (checking) {
  await check()
} else if (listening) {
  await start()
} else {
  console.log('Pass --check or --listen. Mount authvoraExpressMiddleware on Express. See README.md.')
}
