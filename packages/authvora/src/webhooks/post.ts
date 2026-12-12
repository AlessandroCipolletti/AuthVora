import http from 'node:http'
import https from 'node:https'
import type { WebhookTarget } from './ssrf.js'
import { webhookSignature } from './sign.js'

export async function postSignedWebhook(input: {
  target: WebhookTarget
  secret: string
  event: string
  body: string
  timestamp: string
}): Promise<number> {
  const signature = `sha256=${webhookSignature(input.secret, input.timestamp, input.body)}`
  const body = Buffer.from(input.body)
  const headers: Record<string, string> = {
    'content-type': 'application/json',
    'content-length': String(body.length),
    'x-authvora-event': input.event,
    'x-authvora-timestamp': input.timestamp,
    'x-authvora-signature': signature,
  }
  const port = input.target.url.port
    ? Number(input.target.url.port)
    : input.target.url.protocol === 'https:'
      ? 443
      : 80
  const lib = input.target.url.protocol === 'https:' ? https : http
  const address = input.target.address
  const family = input.target.family
  return new Promise((resolve, reject) => {
    const req = lib.request(
      {
        protocol: input.target.url.protocol,
        hostname: input.target.url.hostname,
        servername: input.target.url.protocol === 'https:' ? input.target.url.hostname : undefined,
        port,
        path: `${input.target.url.pathname}${input.target.url.search}`,
        method: 'POST',
        headers,
        timeout: 10_000,
        agent: false,
        lookup: (_hostname, options, callback) => {
          const done = typeof options === 'function' ? options : callback
          const all = typeof options === 'object' && options !== null && 'all' in options ? Boolean(options.all) : false
          if (all) {
            done(null, [{ address, family }])
            return
          }
          done(null, address, family)
        },
      },
      (res) => {
        res.resume()
        res.on('error', reject)
        res.on('end', () => resolve(res.statusCode ?? 0))
      },
    )
    req.on('timeout', () => {
      req.destroy(new Error('timeout'))
    })
    req.on('error', (error) => {
      reject(error)
    })
    req.end(body)
  })
}
