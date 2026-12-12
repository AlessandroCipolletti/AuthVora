import { createCipheriv, createDecipheriv, createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto'
import { jwtSecretProblem, type ResolvedConfig } from '../config.js'
import { AuthvoraError } from '../errors.js'

export interface VerifyWebhookSignatureInput {
  secret: string
  body: string
  timestamp: string | number | null | undefined
  signature: string | null | undefined
  /** Seconds of clock skew. Default 300. A difference greater than this fails. */
  toleranceSeconds?: number
  /** Verifier clock as unix seconds. Default is the current time. */
  nowSeconds?: number
}

export function webhookSignature(secret: string, timestamp: string, body: string): string {
  return createHmac('sha256', secret).update(`${timestamp}.${body}`).digest('hex')
}

/**
 * Compare `X-Authvora-Signature` with HMAC-SHA256 over `timestamp + '.' + raw body`.
 * Pass the raw request body. A bad signature or a timestamp more than the tolerance
 * from `nowSeconds` returns false.
 */
export function verifyWebhookSignature(input: VerifyWebhookSignatureInput): boolean {
  const timestamp = String(input.timestamp ?? '').trim()
  const signature = typeof input.signature === 'string' ? input.signature.trim() : ''
  if (!/^\d{1,12}$/.test(timestamp) || !signature || !input.secret || typeof input.body !== 'string') return false
  const seconds = Number(timestamp)
  const now = input.nowSeconds ?? Math.floor(Date.now() / 1000)
  const tolerance = input.toleranceSeconds ?? 300
  if (!Number.isFinite(now) || !Number.isFinite(tolerance) || tolerance < 0) return false
  if (Math.abs(now - seconds) > tolerance) return false
  const hex = signature.replace(/^sha256=/i, '')
  if (!/^[0-9a-f]+$/i.test(hex) || hex.length % 2 !== 0) return false
  const received = Buffer.from(hex, 'hex')
  const expected = Buffer.from(webhookSignature(input.secret, timestamp, input.body), 'hex')
  return received.length === expected.length && timingSafeEqual(received, expected)
}

export function requireWebhookKey(config: ResolvedConfig): string {
  const key = config.webhooks.encryptionKey?.trim() ?? ''
  const problem = jwtSecretProblem(key)
  if (!key || problem === 'missing') {
    throw new AuthvoraError('WEBHOOK_KEY_MISSING', 'AUTHVORA_WEBHOOK_ENCRYPTION_KEY is not set.')
  }
  if (problem === 'weak' && config.mode !== 'test') {
    throw new AuthvoraError('WEBHOOK_KEY_WEAK', 'AUTHVORA_WEBHOOK_ENCRYPTION_KEY is too short or too easy to guess.')
  }
  return key
}

export function encryptWebhookSecret(secret: string, keyMaterial: string): string {
  const key = createHash('sha256').update(keyMaterial).digest()
  const iv = randomBytes(12)
  const cipher = createCipheriv('aes-256-gcm', key, iv)
  const ciphertext = Buffer.concat([cipher.update(secret, 'utf8'), cipher.final()])
  const tag = cipher.getAuthTag()
  return Buffer.concat([iv, tag, ciphertext]).toString('base64url')
}

export function decryptWebhookSecret(payload: string, keyMaterial: string): string {
  const raw = Buffer.from(payload, 'base64url')
  if (raw.length < 29) throw new Error('secret')
  const iv = raw.subarray(0, 12)
  const tag = raw.subarray(12, 28)
  const ciphertext = raw.subarray(28)
  const key = createHash('sha256').update(keyMaterial).digest()
  const decipher = createDecipheriv('aes-256-gcm', key, iv)
  decipher.setAuthTag(tag)
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString('utf8')
}
