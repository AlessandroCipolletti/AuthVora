import { createHash, createHmac, timingSafeEqual } from 'node:crypto'

export type TokenUse = 'access' | 'refresh'

export interface TokenClaims {
  sub: string
  sid: string
  use: TokenUse
  iat: number
  exp: number
  /** Distinguishes tokens minted in the same second so their hashes do not collide. */
  jti: string
  tid?: string
  amr?: string[]
}

const CLAIM_KEYS = new Set(['sub', 'sid', 'use', 'iat', 'exp', 'jti', 'tid', 'amr'])

export type TokenRead =
  | { ok: true; claims: TokenClaims; expired: boolean }
  | { ok: false; reason: 'malformed' | 'signature' | 'claims' }

function base64url(value: string): string {
  return Buffer.from(value).toString('base64url')
}

export function hashToken(token: string): string {
  return createHash('sha256').update(token).digest('hex')
}

export function hashesEqual(left: string, right: string): boolean {
  const a = Buffer.from(left)
  const b = Buffer.from(right)
  if (a.length !== b.length) return false
  return timingSafeEqual(a, b)
}

export function signToken(claims: TokenClaims, secret: string): string {
  const header = base64url(JSON.stringify({ alg: 'HS256', typ: 'JWT' }))
  const payload = base64url(JSON.stringify(claims))
  const data = `${header}.${payload}`
  const signature = createHmac('sha256', secret).update(data).digest('base64url')
  return `${data}.${signature}`
}

export function readToken(token: string, secret: string, now: Date): TokenRead {
  if (typeof token !== 'string' || token.length < 20 || token.length > 4096) return { ok: false, reason: 'malformed' }
  const parts = token.split('.')
  if (parts.length !== 3) return { ok: false, reason: 'malformed' }
  const [headerPart, payloadPart, signaturePart] = parts
  if (!headerPart || !payloadPart || !signaturePart) return { ok: false, reason: 'malformed' }
  let header: { alg?: unknown }
  try {
    header = JSON.parse(Buffer.from(headerPart, 'base64url').toString('utf8')) as { alg?: unknown }
  } catch {
    return { ok: false, reason: 'malformed' }
  }
  if (!header || header.alg !== 'HS256') return { ok: false, reason: 'signature' }
  const expected = createHmac('sha256', secret).update(`${headerPart}.${payloadPart}`).digest('base64url')
  const actual = Buffer.from(signaturePart)
  const wanted = Buffer.from(expected)
  if (actual.length !== wanted.length || !timingSafeEqual(actual, wanted)) return { ok: false, reason: 'signature' }
  let body: Record<string, unknown>
  try {
    const parsed: unknown = JSON.parse(Buffer.from(payloadPart, 'base64url').toString('utf8'))
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return { ok: false, reason: 'claims' }
    body = parsed as Record<string, unknown>
  } catch {
    return { ok: false, reason: 'malformed' }
  }
  for (const key of Object.keys(body)) {
    if (!CLAIM_KEYS.has(key)) return { ok: false, reason: 'claims' }
  }
  if (typeof body.sub !== 'string' || body.sub.length === 0 || typeof body.sid !== 'string' || body.sid.length === 0) {
    return { ok: false, reason: 'claims' }
  }
  if (body.use !== 'access' && body.use !== 'refresh') return { ok: false, reason: 'claims' }
  if (typeof body.iat !== 'number' || typeof body.exp !== 'number') return { ok: false, reason: 'claims' }
  if (typeof body.jti !== 'string' || body.jti.length === 0) return { ok: false, reason: 'claims' }
  if (body.tid !== undefined && (typeof body.tid !== 'string' || body.tid.length === 0)) return { ok: false, reason: 'claims' }
  if (body.amr !== undefined) {
    if (!Array.isArray(body.amr) || body.amr.some((item) => typeof item !== 'string')) return { ok: false, reason: 'claims' }
  }
  const claims: TokenClaims = {
    sub: body.sub,
    sid: body.sid,
    use: body.use,
    iat: body.iat,
    exp: body.exp,
    jti: body.jti,
  }
  if (typeof body.tid === 'string') claims.tid = body.tid
  if (Array.isArray(body.amr)) claims.amr = body.amr.filter((item): item is string => typeof item === 'string')
  const expired = claims.exp <= Math.floor(now.getTime() / 1000)
  return { ok: true, claims, expired }
}
