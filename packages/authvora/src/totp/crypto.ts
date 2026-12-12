import { createCipheriv, createDecipheriv, createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto'
import { AuthvoraError } from '../errors.js'
import type { ResolvedConfig } from '../config.js'

const BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
export const TOTP_PERIOD_SECONDS = 30
export const TOTP_DIGITS = 6
export const MFA_TTL_MS = 5 * 60 * 1000
export const RECOVERY_CODE_COUNT = 8

export function requirePepper(config: ResolvedConfig): string {
  const pepper = config.totpPepper?.trim() ?? ''
  if (pepper.length < 32 || new Set(pepper).size < 8) {
    if (config.mode === 'test' && pepper.length > 0) return pepper
    throw new AuthvoraError('INVALID_CONFIG', 'AUTHVORA_TOTP_PEPPER is missing or too weak.')
  }
  return pepper
}

export function encryptSecret(secret: Buffer, pepper: string): string {
  const key = createHash('sha256').update(pepper).digest()
  const iv = randomBytes(12)
  const cipher = createCipheriv('aes-256-gcm', key, iv)
  const ciphertext = Buffer.concat([cipher.update(secret), cipher.final()])
  const tag = cipher.getAuthTag()
  return Buffer.concat([iv, tag, ciphertext]).toString('base64url')
}

export function decryptSecret(payload: string, pepper: string): Buffer {
  const raw = Buffer.from(payload, 'base64url')
  if (raw.length < 29) throw new Error('secret')
  const iv = raw.subarray(0, 12)
  const tag = raw.subarray(12, 28)
  const ciphertext = raw.subarray(28)
  const key = createHash('sha256').update(pepper).digest()
  const decipher = createDecipheriv('aes-256-gcm', key, iv)
  decipher.setAuthTag(tag)
  return Buffer.concat([decipher.update(ciphertext), decipher.final()])
}

export function base32Encode(data: Buffer): string {
  let bits = 0
  let value = 0
  let output = ''
  for (const byte of data) {
    value = (value << 8) | byte
    bits += 8
    while (bits >= 5) {
      output += BASE32[(value >>> (bits - 5)) & 31]
      bits -= 5
    }
  }
  if (bits > 0) output += BASE32[(value << (5 - bits)) & 31]
  return output
}

export function base32Decode(input: string): Buffer {
  const clean = input.trim().toUpperCase().replace(/=+$/g, '')
  let bits = 0
  let value = 0
  const out: number[] = []
  for (const char of clean) {
    const index = BASE32.indexOf(char)
    if (index < 0) throw new Error('base32')
    value = (value << 5) | index
    bits += 5
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff)
      bits -= 8
    }
  }
  return Buffer.from(out)
}

export function hotp(secret: Buffer, counter: number): string {
  const buf = Buffer.alloc(8)
  buf.writeBigUInt64BE(BigInt(counter))
  const hmac = createHmac('sha1', secret).update(buf).digest()
  const offset = hmac[hmac.length - 1]! & 0x0f
  const binary =
    ((hmac[offset]! & 0x7f) << 24) |
    ((hmac[offset + 1]! & 0xff) << 16) |
    ((hmac[offset + 2]! & 0xff) << 8) |
    (hmac[offset + 3]! & 0xff)
  return (binary % 1_000_000).toString().padStart(TOTP_DIGITS, '0')
}

export function totpMatches(secret: Buffer, code: string, now: Date): boolean {
  if (!/^\d{6}$/.test(code)) return false
  const counter = Math.floor(now.getTime() / 1000 / TOTP_PERIOD_SECONDS)
  const presented = Buffer.from(code)
  let ok = false
  for (const delta of [-1, 0, 1]) {
    const expected = Buffer.from(hotp(secret, counter + delta))
    ok = ok || timingSafeEqual(presented, expected)
  }
  return ok
}

export function totpCode(base32Secret: string, now: Date = new Date(), windowStep = 0): string {
  const counter = Math.floor(now.getTime() / 1000 / TOTP_PERIOD_SECONDS) + windowStep
  return hotp(base32Decode(base32Secret), counter)
}

export function otpauthUri(email: string, secret: string): string {
  const label = encodeURIComponent(`AuthVora:${email}`)
  const query = new URLSearchParams({
    secret,
    issuer: 'AuthVora',
    algorithm: 'SHA1',
    digits: String(TOTP_DIGITS),
    period: String(TOTP_PERIOD_SECONDS),
  })
  return `otpauth://totp/${label}?${query.toString()}`
}

const RECOVERY_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'

export function generateRecoveryCode(): string {
  const bytes = randomBytes(8)
  let raw = ''
  for (const byte of bytes) raw += RECOVERY_ALPHABET[byte % RECOVERY_ALPHABET.length]
  return `${raw.slice(0, 4)}-${raw.slice(4)}`
}

export function normalizeRecoveryCode(value: string): string | null {
  const compact = value.trim().toUpperCase().replace(/[\s-]/g, '')
  if (!/^[ABCDEFGHJKLMNPQRSTUVWXYZ23456789]{8}$/.test(compact)) return null
  return compact
}
