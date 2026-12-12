import type { ResolvedConfig } from '../config.js'
import { randomBytes, randomUUID } from 'node:crypto'
import { hashToken } from '../identity/jwt.js'
import { MFA_TTL_MS } from './crypto.js'
import { MfaRepository, TotpRepository } from './repository.js'

export interface MfaChallenge {
  token: string
  enrollmentRequired: boolean
}

export function mfaPolicyApplies(config: ResolvedConfig): boolean {
  return config.features.includes('totp') && config.secondFactors.includes('totp') && config.totpPolicy !== 'off'
}

export async function beginMfaChallenge(
  secrets: TotpRepository,
  tokens: MfaRepository,
  config: ResolvedConfig,
  userId: string,
  amr: string[],
): Promise<MfaChallenge | null> {
  if (!mfaPolicyApplies(config)) return null
  const active = await secrets.findByStatus(userId, 'active')
  if (config.totpPolicy === 'optional' && !active) return null
  const enrollmentRequired = !active
  const token = randomBytes(32).toString('base64url')
  const now = config.now()
  await tokens.insert({
    id: randomUUID(),
    userId,
    tokenHash: hashToken(token),
    purpose: enrollmentRequired ? 'enroll' : 'verify',
    amr: amr.join(','),
    expiresAt: new Date(now.getTime() + MFA_TTL_MS).toISOString(),
    createdAt: now.toISOString(),
  })
  return { token, enrollmentRequired }
}
