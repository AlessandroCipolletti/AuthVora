import { createHmac, timingSafeEqual } from 'node:crypto'

export const MCP_ACCESS_TYP = 'authvora_mcp_access'
export const MCP_ACCESS_TTL_SECONDS = 15 * 60
export const MCP_REFRESH_TTL_SECONDS = 30 * 24 * 60 * 60
export const MCP_CODE_TTL_SECONDS = 10 * 60

const CLAIM_KEYS = new Set(['typ', 'sub', 'cid', 'scope', 'iat', 'exp', 'jti'])

export interface McpAccessClaims {
  sub: string
  cid: string
  scope: string
  iat: number
  exp: number
  jti: string
}

export function signMcpAccess(input: { sub: string; cid: string; scope: string; iat: number; jti: string }, secret: string): string {
  const payload = {
    typ: MCP_ACCESS_TYP,
    sub: input.sub,
    cid: input.cid,
    scope: input.scope,
    iat: input.iat,
    exp: input.iat + MCP_ACCESS_TTL_SECONDS,
    jti: input.jti,
  }
  const header = base64url(JSON.stringify({ alg: 'HS256', typ: 'JWT' }))
  const body = base64url(JSON.stringify(payload))
  const data = `${header}.${body}`
  const signature = createHmac('sha256', secret).update(data).digest('base64url')
  return `${data}.${signature}`
}

export function readMcpAccess(token: string, secret: string, now: Date): McpAccessClaims | null {
  if (typeof token !== 'string' || token.length < 20 || token.length > 4096) return null
  const parts = token.split('.')
  if (parts.length !== 3) return null
  const headerPart = parts[0]
  const payloadPart = parts[1]
  const signaturePart = parts[2]
  if (!headerPart || !payloadPart || !signaturePart) return null
  let header: { alg?: unknown }
  try {
    header = JSON.parse(Buffer.from(headerPart, 'base64url').toString('utf8')) as { alg?: unknown }
  } catch {
    return null
  }
  if (!header || header.alg !== 'HS256') return null
  const expected = createHmac('sha256', secret).update(`${headerPart}.${payloadPart}`).digest('base64url')
  const actual = Buffer.from(signaturePart)
  const wanted = Buffer.from(expected)
  if (actual.length !== wanted.length || !timingSafeEqual(actual, wanted)) return null
  let body: Record<string, unknown>
  try {
    const parsed: unknown = JSON.parse(Buffer.from(payloadPart, 'base64url').toString('utf8'))
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return null
    body = parsed as Record<string, unknown>
  } catch {
    return null
  }
  for (const key of Object.keys(body)) {
    if (!CLAIM_KEYS.has(key)) return null
  }
  if (body.typ !== MCP_ACCESS_TYP) return null
  if (typeof body.sub !== 'string' || body.sub.length === 0 || typeof body.cid !== 'string' || body.cid.length === 0) return null
  if (typeof body.scope !== 'string' || typeof body.jti !== 'string' || body.jti.length === 0) return null
  if (typeof body.iat !== 'number' || typeof body.exp !== 'number') return null
  if (body.exp <= Math.floor(now.getTime() / 1000)) return null
  return { sub: body.sub, cid: body.cid, scope: body.scope, iat: body.iat, exp: body.exp, jti: body.jti }
}

function base64url(value: string): string {
  return Buffer.from(value).toString('base64url')
}
