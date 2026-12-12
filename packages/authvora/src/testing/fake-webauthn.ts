import { createHash, createSign, generateKeyPairSync, randomBytes, type KeyObject } from 'node:crypto'
import { buildAuthData } from '../webauthn/ceremony.js'
import { encodeCoseEs256, encodeNoneAttestation } from '../webauthn/cbor.js'

export interface FakeWebAuthnOptions {
  origin?: string
}

export interface FakeCeremonyOverrides {
  origin?: string
  rpId?: string
  signCount?: number
  credentialId?: string
}

export interface FakeWebAuthn {
  readonly origin: string
  register: (options: Record<string, unknown>, overrides?: FakeCeremonyOverrides) => Record<string, unknown>
  authenticate: (options: Record<string, unknown>, overrides?: FakeCeremonyOverrides) => Record<string, unknown>
}

interface StoredKey {
  privateKey: KeyObject
  userHandle: string
  signCount: number
}

export function createFakeWebAuthn(options: FakeWebAuthnOptions = {}): FakeWebAuthn {
  const keys = new Map<string, StoredKey>()
  const origin = options.origin ?? 'https://app.example'
  return {
    origin,
    register(creation, overrides = {}) {
      const rp = asRecord(creation.rp)
      const user = asRecord(creation.user)
      const rpId = overrides.rpId ?? (typeof rp.id === 'string' ? rp.id : 'localhost')
      const usedOrigin = overrides.origin ?? origin
      const credentialId = randomBytes(16)
      const pair = generateKeyPairSync('ec', { namedCurve: 'prime256v1' })
      const jwk = pair.publicKey.export({ format: 'jwk' }) as { x?: string; y?: string }
      if (!jwk.x || !jwk.y) throw new Error('Fake WebAuthn could not export a public key.')
      const cose = encodeCoseEs256(Buffer.from(jwk.x, 'base64url'), Buffer.from(jwk.y, 'base64url'))
      const signCount = overrides.signCount ?? 0
      const authData = buildAuthData({
        rpId,
        signCount,
        credentialId,
        coseKey: cose,
        aaguid: Buffer.alloc(16),
      })
      const id = credentialId.toString('base64url')
      const userHandle = typeof user.id === 'string' ? user.id : ''
      keys.set(id, { privateKey: pair.privateKey, userHandle, signCount })
      const clientDataJSON = Buffer.from(JSON.stringify({
        type: 'webauthn.create',
        challenge: creation.challenge,
        origin: usedOrigin,
        crossOrigin: false,
      }))
      return {
        id,
        rawId: id,
        type: 'public-key',
        response: {
          clientDataJSON: clientDataJSON.toString('base64url'),
          attestationObject: Buffer.from(encodeNoneAttestation(authData)).toString('base64url'),
          transports: ['internal'],
        },
      }
    },
    authenticate(request, overrides = {}) {
      const rpId = overrides.rpId ?? (typeof request.rpId === 'string' ? request.rpId : 'localhost')
      const usedOrigin = overrides.origin ?? origin
      const allow = Array.isArray(request.allowCredentials) ? request.allowCredentials : []
      const allowedIds = allow.map((item) => asRecord(item).id).filter((id): id is string => typeof id === 'string')
      const id = overrides.credentialId ?? allowedIds.find((candidate) => keys.has(candidate)) ?? [...keys.keys()].at(-1)
      if (!id) throw new Error('Fake WebAuthn has no credential.')
      const stored = keys.get(id)
      if (!stored) throw new Error('Fake WebAuthn has no credential.')
      const signCount = overrides.signCount ?? stored.signCount + 1
      stored.signCount = signCount
      const authData = buildAuthData({ rpId, signCount })
      const clientDataJSON = Buffer.from(JSON.stringify({
        type: 'webauthn.get',
        challenge: request.challenge,
        origin: usedOrigin,
        crossOrigin: false,
      }))
      const signer = createSign('SHA256')
      signer.update(Buffer.concat([authData, hashClient(clientDataJSON)]))
      signer.end()
      return {
        id,
        rawId: id,
        type: 'public-key',
        response: {
          clientDataJSON: clientDataJSON.toString('base64url'),
          authenticatorData: authData.toString('base64url'),
          signature: signer.sign(stored.privateKey).toString('base64url'),
          userHandle: stored.userHandle,
        },
      }
    },
  }
}

function hashClient(clientDataJSON: Buffer): Buffer {
  return createHash('sha256').update(clientDataJSON).digest()
}

function asRecord(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return {}
  return value as Record<string, unknown>
}
