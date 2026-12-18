import { createHash, createHmac, createPrivateKey, createPublicKey, sign, timingSafeEqual, verify, type KeyObject } from 'node:crypto'
import { AuthvoraError } from '../errors.js'

export type TokenUse = 'access' | 'refresh'
export type JwtAlgorithm = 'HS256' | 'EdDSA'
export type JwtKeyProblem = 'missing' | 'invalid-private' | 'invalid-previous'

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

export interface JwtSigner {
  alg: JwtAlgorithm
  kid: string | null
  secret: string | null
  privateKey: KeyObject | null
  publicKey: KeyObject | null
  previous: Array<{ kid: string; key: KeyObject }>
}

export interface PublicJwk {
  kty: 'OKP'
  crv: 'Ed25519'
  x: string
  kid: string
  alg: 'EdDSA'
  use: 'sig'
}

export interface BuiltJwt {
  signer: JwtSigner
  problem: JwtKeyProblem | null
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

export function hs256Signer(secret: string | null): JwtSigner {
  return { alg: 'HS256', kid: null, secret, privateKey: null, publicKey: null, previous: [] }
}

export function buildEdDsaSigner(input: {
  privateKeyPem: string | undefined
  keyId: string | undefined
  previousPems: readonly string[]
}): BuiltJwt {
  const explicit = input.keyId?.trim() ?? ''
  if (explicit && !/^[A-Za-z0-9_-]{1,64}$/.test(explicit)) {
    throw new AuthvoraError('INVALID_CONFIG', 'AUTHVORA_JWT_KEY_ID must be 1 to 64 letters, digits, underscores, or hyphens.')
  }
  const privatePem = input.privateKeyPem?.trim() ?? ''
  if (!privatePem) {
    return { signer: { alg: 'EdDSA', kid: explicit || null, secret: null, privateKey: null, publicKey: null, previous: [] }, problem: 'missing' }
  }
  const privateKey = readPrivateEd25519(privatePem)
  if (!privateKey) {
    return { signer: { alg: 'EdDSA', kid: null, secret: null, privateKey: null, publicKey: null, previous: [] }, problem: 'invalid-private' }
  }
  const publicKey = createPublicKey(privateKey)
  const kid = explicit || derivedKeyId(publicKey)
  const previous: Array<{ kid: string; key: KeyObject }> = []
  for (const entry of input.previousPems) {
    const parsed = previousEntry(entry)
    const key = readPublicEd25519(parsed.pem)
    if (!key) {
      return { signer: { alg: 'EdDSA', kid, secret: null, privateKey, publicKey, previous: [] }, problem: 'invalid-previous' }
    }
    const previousKid = parsed.kid ?? derivedKeyId(key)
    if (previousKid === kid || previous.some((item) => item.kid === previousKid)) {
      throw new AuthvoraError('INVALID_CONFIG', 'JWT key ids must be unique.')
    }
    previous.push({ kid: previousKid, key })
  }
  return { signer: { alg: 'EdDSA', kid, secret: null, privateKey, publicKey, previous }, problem: null }
}

export function publicJwks(signer: JwtSigner): { keys: PublicJwk[] } {
  if (signer.alg !== 'EdDSA') return { keys: [] }
  const keys: PublicJwk[] = []
  if (signer.publicKey && signer.kid) keys.push(toPublicJwk(signer.publicKey, signer.kid))
  for (const item of signer.previous) keys.push(toPublicJwk(item.key, item.kid))
  return { keys }
}

export function signToken(claims: TokenClaims, signer: JwtSigner): string {
  return signPayload(claims, signer)
}

export function readToken(token: string, signer: JwtSigner, now: Date): TokenRead {
  const opened = openJwt(token, signer)
  if (!opened.ok) return opened
  const body = opened.body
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

export function signPayload(payload: object, signer: JwtSigner): string {
  const header: Record<string, string> = { alg: signer.alg, typ: 'JWT' }
  if (signer.alg === 'EdDSA') {
    if (!signer.kid || !signer.privateKey) {
      throw new AuthvoraError('JWT_KEY_MISSING', 'AUTHVORA_JWT_PRIVATE_KEY is required.')
    }
    header.kid = signer.kid
  } else if (!signer.secret) {
    throw new AuthvoraError('JWT_SECRET_MISSING', 'AUTHVORA_JWT_SECRET is required.')
  }
  const headerPart = base64url(JSON.stringify(header))
  const payloadPart = base64url(JSON.stringify(payload))
  const data = `${headerPart}.${payloadPart}`
  const signature = signer.alg === 'EdDSA'
    ? sign(null, Buffer.from(data), signer.privateKey as KeyObject).toString('base64url')
    : createHmac('sha256', signer.secret as string).update(data).digest('base64url')
  return `${data}.${signature}`
}

export function openJwt(token: string, signer: JwtSigner): { ok: true; body: Record<string, unknown> } | { ok: false; reason: 'malformed' | 'signature' } {
  if (typeof token !== 'string' || token.length < 20 || token.length > 4096) return { ok: false, reason: 'malformed' }
  const parts = token.split('.')
  if (parts.length !== 3) return { ok: false, reason: 'malformed' }
  const [headerPart, payloadPart, signaturePart] = parts
  if (!headerPart || !payloadPart || !signaturePart) return { ok: false, reason: 'malformed' }
  let header: { alg?: unknown; kid?: unknown }
  try {
    header = JSON.parse(Buffer.from(headerPart, 'base64url').toString('utf8')) as { alg?: unknown; kid?: unknown }
  } catch {
    return { ok: false, reason: 'malformed' }
  }
  if (!header || header.alg === 'none' || header.alg !== signer.alg) return { ok: false, reason: 'signature' }
  const data = `${headerPart}.${payloadPart}`
  if (signer.alg === 'HS256') {
    if (!signer.secret) return { ok: false, reason: 'signature' }
    const expected = createHmac('sha256', signer.secret).update(data).digest('base64url')
    const actual = Buffer.from(signaturePart)
    const wanted = Buffer.from(expected)
    if (actual.length !== wanted.length || !timingSafeEqual(actual, wanted)) return { ok: false, reason: 'signature' }
  } else {
    const key = keyForKid(signer, header.kid)
    if (!key || !verifyEd25519(data, key, signaturePart)) return { ok: false, reason: 'signature' }
  }
  try {
    const parsed: unknown = JSON.parse(Buffer.from(payloadPart, 'base64url').toString('utf8'))
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return { ok: false, reason: 'malformed' }
    return { ok: true, body: parsed as Record<string, unknown> }
  } catch {
    return { ok: false, reason: 'malformed' }
  }
}

function keyForKid(signer: JwtSigner, kid: unknown): KeyObject | null {
  if (typeof kid !== 'string' || kid.length === 0) return null
  if (signer.publicKey && signer.kid === kid) return signer.publicKey
  return signer.previous.find((item) => item.kid === kid)?.key ?? null
}

function verifyEd25519(data: string, key: KeyObject, signaturePart: string): boolean {
  const signature = Buffer.from(signaturePart, 'base64url')
  if (signature.length !== 64) return false
  return verify(null, Buffer.from(data), key, signature)
}

function derivedKeyId(publicKey: KeyObject): string {
  const exported = publicKey.export({ format: 'jwk' }) as { x?: string }
  if (!exported.x) throw new AuthvoraError('JWT_KEY_INVALID', 'AUTHVORA_JWT_PRIVATE_KEY must be a PKCS8 Ed25519 key.')
  return createHash('sha256').update(Buffer.from(exported.x, 'base64url')).digest('base64url').slice(0, 12)
}

function toPublicJwk(publicKey: KeyObject, kid: string): PublicJwk {
  const exported = publicKey.export({ format: 'jwk' }) as { kty?: string; crv?: string; x?: string; d?: string }
  if (exported.d || exported.kty !== 'OKP' || exported.crv !== 'Ed25519' || !exported.x) {
    throw new AuthvoraError('JWT_KEY_INVALID', 'AUTHVORA_JWT_PRIVATE_KEY must be a PKCS8 Ed25519 key.')
  }
  return { kty: 'OKP', crv: 'Ed25519', x: exported.x, kid, alg: 'EdDSA', use: 'sig' }
}

function readPrivateEd25519(pem: string): KeyObject | null {
  const normalized = pem.trim().replace(/\\n/g, '\n')
  if (!normalized.includes('BEGIN PRIVATE KEY') || normalized.includes('BEGIN EC PRIVATE KEY') || normalized.includes('BEGIN OPENSSH')) {
    return null
  }
  try {
    const key = createPrivateKey(normalized)
    if (key.asymmetricKeyType !== 'ed25519') return null
    return key
  } catch {
    return null
  }
}

function previousEntry(value: string): { kid?: string; pem: string } {
  const trimmed = value.trim()
  const marked = /^kid:([A-Za-z0-9_-]{1,64}):([\s\S]+)$/.exec(trimmed)
  if (marked?.[1] && marked[2]) return { kid: marked[1], pem: marked[2].trim() }
  return { pem: trimmed }
}

function readPublicEd25519(pem: string): KeyObject | null {
  const normalized = pem.trim().replace(/\\n/g, '\n')
  if (!normalized.includes('BEGIN PUBLIC KEY') || normalized.includes('PRIVATE KEY')) return null
  try {
    const key = createPublicKey(normalized)
    if (key.asymmetricKeyType !== 'ed25519') return null
    return key
  } catch {
    return null
  }
}
