import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { GET, closeExample } from './route.ts'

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

async function check(): Promise<void> {
  try {
    const response = await GET(new Request('http://127.0.0.1/auth/v1/login-methods'))
    if (!response.ok) throw new Error(`Login methods failed with ${response.status}`)
    const body = await response.json() as { methods?: string[] }
    if (!body.methods?.includes('password')) throw new Error('Password was not listed')
    console.log(JSON.stringify({ ok: true, example: 'next-app-router' }))
  } finally {
    await closeExample()
  }
}

async function listen(): Promise<void> {
  const server = createServer((req, res) => {
    void toRequest(req).then((request) => GET(request)).then((response) => writeResponse(res, response)).catch(() => {
      if (!res.headersSent) res.statusCode = 500
      res.end()
    })
  })
  await new Promise<void>((resolve) => {
    server.listen(Number(process.env.PORT ?? 8787), '127.0.0.1', () => resolve())
  })
}

if (process.argv.includes('--check')) {
  await check()
} else if (process.argv.includes('--listen')) {
  await listen()
} else {
  console.log('Pass --check or --listen. Copy route.ts to app/auth/[[...path]]/route.ts. See README.md.')
}
