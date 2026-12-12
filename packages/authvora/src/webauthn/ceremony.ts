import { createHash, createPublicKey, createVerify, timingSafeEqual, type KeyObject } from 'node:crypto'
import { AuthvoraError } from '../errors.js'
import { cborDecode, cborRead, mapGet, type Cbor } from './cbor.js'
import { rpIdMatchesOrigin } from './rp.js'

export const WEBAUTHN_TIMEOUT_MS = 300_000
export const CHALLENGE_TTL_MS = 5 * 60 * 1000

export function webauthnInvalid(): never {
  throw new AuthvoraError('WEBAUTHN_INVALID', 'Passkey ceremony is invalid.')
}

export function bytesFromBase64Url(value: string): Buffer {
  if (typeof value !== 'string' || !/^[A-Za-z0-9_-]{1,4096}$/.test(value)) webauthnInvalid()
  return Buffer.from(value, 'base64url')
}

export interface ParsedAuthData {
  rpIdHash: Buffer
  flags: number
  signCount: number
  aaguid?: Buffer
  credentialId?: Buffer
  coseKey?: Buffer
}

export function buildAuthData(input: {
  rpId: string
  signCount: number
  credentialId?: Buffer
  coseKey?: Uint8Array
  aaguid?: Buffer
}): Buffer {
  const rpIdHash = createHash('sha256').update(input.rpId).digest()
  const attested = Boolean(input.credentialId && input.coseKey)
  const flags = attested ? 0x45 : 0x05
  const header = Buffer.alloc(37)
  rpIdHash.copy(header, 0)
  header[32] = flags
  header.writeUInt32BE(input.signCount >>> 0, 33)
  if (!attested || !input.credentialId || !input.coseKey) return header
  const aaguid = input.aaguid ?? Buffer.alloc(16)
  const idLen = Buffer.alloc(2)
  idLen.writeUInt16BE(input.credentialId.length, 0)
  return Buffer.concat([header, aaguid, idLen, input.credentialId, Buffer.from(input.coseKey)])
}

export function parseAuthData(data: Buffer): ParsedAuthData {
  if (data.length < 37) webauthnInvalid()
  const rpIdHash = Buffer.from(data.subarray(0, 32))
  const flags = data[32] ?? 0
  const signCount = data.readUInt32BE(33)
  if ((flags & 0x01) === 0) webauthnInvalid()
  const parsed: ParsedAuthData = { rpIdHash, flags, signCount }
  if ((flags & 0x40) === 0) return parsed
  if (data.length < 55) webauthnInvalid()
  const aaguid = Buffer.from(data.subarray(37, 53))
  const credLen = data.readUInt16BE(53)
  const idStart = 55
  const idEnd = idStart + credLen
  if (credLen < 1 || idEnd > data.length) webauthnInvalid()
  const credentialId = Buffer.from(data.subarray(idStart, idEnd))
  let cose: { value: Cbor; offset: number }
  try {
    cose = cborRead(data.subarray(idEnd), 0)
  } catch {
    webauthnInvalid()
  }
  const coseKey = Buffer.from(data.subarray(idEnd, idEnd + cose.offset))
  return { rpIdHash, flags, signCount, aaguid, credentialId, coseKey }
}

export function parseNoneAttestation(encoded: Buffer): Buffer {
  let decoded: Cbor
  try {
    decoded = cborDecode(encoded)
  } catch {
    webauthnInvalid()
  }
  if (!(decoded instanceof Map)) webauthnInvalid()
  if (mapGet(decoded, 'fmt') !== 'none') webauthnInvalid()
  const authData = mapGet(decoded, 'authData')
  if (!(authData instanceof Uint8Array) || authData.length < 37) webauthnInvalid()
  return Buffer.from(authData)
}

export interface ClientData {
  type: string
  challenge: string
  origin: string
}

export function parseClientData(encoded: Buffer): ClientData {
  let parsed: unknown
  try {
    parsed = JSON.parse(encoded.toString('utf8'))
  } catch {
    webauthnInvalid()
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) webauthnInvalid()
  const record = parsed as Record<string, unknown>
  if (record.crossOrigin === true) webauthnInvalid()
  if (typeof record.type !== 'string' || typeof record.challenge !== 'string' || typeof record.origin !== 'string') webauthnInvalid()
  if (!/^https?:\/\//.test(record.origin)) webauthnInvalid()
  return { type: record.type, challenge: record.challenge, origin: record.origin }
}

export function assertCeremony(input: {
  clientData: ClientData
  authData: ParsedAuthData
  expectedType: 'webauthn.create' | 'webauthn.get'
  challenge: string
  origin: string
  rpId: string
}): void {
  if (input.clientData.type !== input.expectedType) webauthnInvalid()
  if (input.clientData.challenge !== input.challenge) webauthnInvalid()
  if (input.clientData.origin !== input.origin) webauthnInvalid()
  if (!rpIdMatchesOrigin(input.rpId, input.origin)) webauthnInvalid()
  const expected = createHash('sha256').update(input.rpId).digest()
  if (expected.length !== input.authData.rpIdHash.length || !timingSafeEqual(expected, input.authData.rpIdHash)) webauthnInvalid()
}

export function publicKeyFromCose(coseKey: Buffer): KeyObject {
  let decoded: Cbor
  try {
    decoded = cborDecode(coseKey)
  } catch {
    webauthnInvalid()
  }
  if (!(decoded instanceof Map)) webauthnInvalid()
  if (mapGet(decoded, 1) !== 2 || mapGet(decoded, 3) !== -7 || mapGet(decoded, -1) !== 1) webauthnInvalid()
  const x = mapGet(decoded, -2)
  const y = mapGet(decoded, -3)
  if (!(x instanceof Uint8Array) || !(y instanceof Uint8Array) || x.length !== 32 || y.length !== 32) webauthnInvalid()
  try {
    return createPublicKey({
      key: { kty: 'EC', crv: 'P-256', x: Buffer.from(x).toString('base64url'), y: Buffer.from(y).toString('base64url') },
      format: 'jwk',
    })
  } catch {
    webauthnInvalid()
  }
}

export function verifyWebAuthnSignature(publicKey: KeyObject, authenticatorData: Buffer, clientDataJSON: Buffer, signature: Buffer): boolean {
  const hash = createHash('sha256').update(clientDataJSON).digest()
  const verifier = createVerify('SHA256')
  verifier.update(Buffer.concat([authenticatorData, hash]))
  verifier.end()
  try {
    return verifier.verify(publicKey, signature)
  } catch {
    return false
  }
}

export function counterAccepts(stored: number, next: number): boolean {
  if (stored === 0 && next === 0) return true
  return next > stored
}

export function aaguidText(aaguid: Buffer | undefined): string | null {
  if (!aaguid || aaguid.length !== 16) return null
  const hex = aaguid.toString('hex')
  if (/^0+$/.test(hex)) return hex
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`
}
