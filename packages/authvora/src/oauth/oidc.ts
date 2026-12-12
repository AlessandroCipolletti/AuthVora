import { createPublicKey, verify, type JsonWebKey as CryptoJsonWebKey } from 'node:crypto'
import { AuthvoraError } from '../errors.js'
import type { OAuthTransport } from './types.js'

const TOKEN_INVALID = 'OAuth token is invalid.'
const SKEW_SECONDS = 300

export interface OidcExpectation {
  /** Google issues both `https://accounts.google.com` and `accounts.google.com`. */
  issuer: string | readonly string[]
  audience: string
  nonce?: string
  now: Date
}

export async function verifyProviderIdToken(
  token: unknown,
  jwksUrl: string,
  expected: OidcExpectation,
  transport: OAuthTransport | undefined,
  fetchJson: (url: string, transport: OAuthTransport | undefined) => Promise<unknown>,
): Promise<Record<string, unknown>> {
  if (typeof token !== 'string' || token.length < 20 || token.length > 8192) fail()
  const jwks = await fetchJson(jwksUrl, transport)
  const keys = jwks && typeof jwks === 'object' && !Array.isArray(jwks) && Array.isArray((jwks as { keys?: unknown }).keys)
    ? ((jwks as { keys: unknown[] }).keys)
    : undefined
  if (!keys) fail()
  const claims = verifyRs256(token, keys)
  assertOidcClaims(claims, expected)
  return claims
}

export function assertOidcClaims(claims: Record<string, unknown>, expected: OidcExpectation): void {
  const allowedIssuers = typeof expected.issuer === 'string' ? [expected.issuer] : expected.issuer
  if (typeof claims.iss !== 'string' || !allowedIssuers.some((issuer) => issuer === claims.iss)) fail()
  const audience = claims.aud
  const audiences = Array.isArray(audience) ? audience : [audience]
  if (!audiences.includes(expected.audience)) fail()
  if (expected.nonce !== undefined) {
    if (typeof claims.nonce !== 'string' || claims.nonce.length === 0 || claims.nonce !== expected.nonce) fail()
  }
  const now = Math.floor(expected.now.getTime() / 1000)
  if (typeof claims.exp !== 'number' || !Number.isFinite(claims.exp) || claims.exp < now - SKEW_SECONDS) fail()
  if (typeof claims.iat === 'number' && claims.iat > now + SKEW_SECONDS) fail()
  if (typeof claims.nbf === 'number' && claims.nbf > now + SKEW_SECONDS) fail()
  if (typeof claims.sub !== 'string' || claims.sub.length === 0) fail()
}

function verifyRs256(token: string, keys: unknown[]): Record<string, unknown> {
  const parts = token.split('.')
  if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) fail()
  const header = decodePart(parts[0])
  if (!header || header.alg !== 'RS256' || typeof header.kid !== 'string') fail()
  const jwk = keys.find((key) => {
    if (!key || typeof key !== 'object' || Array.isArray(key)) return false
    const record = key as { kid?: unknown; alg?: unknown }
    return record.kid === header.kid && (record.alg === undefined || record.alg === 'RS256')
  })
  if (!jwk || typeof jwk !== 'object') fail()
  const key = createPublicKeySafe(jwk)
  const data = Buffer.from(`${parts[0]}.${parts[1]}`)
  const signature = signatureBytes(parts[2])
  let valid = false
  try {
    valid = verify('sha256', data, key, signature)
  } catch {
    fail()
  }
  if (!valid) fail()
  const payload = decodePart(parts[1])
  if (!payload) fail()
  return payload
}

function createPublicKeySafe(jwk: unknown): ReturnType<typeof createPublicKey> {
  try {
    return createPublicKey({ key: jwk as CryptoJsonWebKey, format: 'jwk' })
  } catch {
    fail()
  }
}

function signatureBytes(part: string): Buffer {
  try {
    return Buffer.from(part, 'base64url')
  } catch {
    fail()
  }
}

function decodePart(part: string): Record<string, unknown> | undefined {
  try {
    const parsed: unknown = JSON.parse(Buffer.from(part, 'base64url').toString('utf8'))
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return undefined
    return parsed as Record<string, unknown>
  } catch {
    return undefined
  }
}

function fail(): never {
  throw new AuthvoraError('OAUTH_TOKEN_INVALID', TOKEN_INVALID)
}
