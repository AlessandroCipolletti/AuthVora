import { AuthvoraError } from '../errors.js'

export interface EmailVerificationSubject {
  emailVerifiedAt: string | null
  createdAt: string
}

export interface EmailVerificationPolicy {
  graceHours: number
}

export interface EmailVerificationStatus {
  lockout: boolean
  hoursRemaining: number | null
}

const LOCKOUT_MESSAGE = 'Confirm your email to continue.'

export function emailVerificationStatus(
  user: EmailVerificationSubject,
  config: EmailVerificationPolicy,
  now: Date = new Date(),
): EmailVerificationStatus {
  if (user.emailVerifiedAt) return { lockout: false, hoursRemaining: null }
  if (!(config.graceHours > 0)) return { lockout: true, hoursRemaining: null }
  const created = Date.parse(user.createdAt)
  if (!Number.isFinite(created)) return { lockout: true, hoursRemaining: null }
  const deadline = created + config.graceHours * 3_600_000
  const current = now.getTime()
  if (current > deadline) return { lockout: true, hoursRemaining: null }
  const hours = (deadline - current) / 3_600_000
  return { lockout: false, hoursRemaining: Math.round(hours * 1000) / 1000 }
}

export function isEmailVerificationLockout(
  user: EmailVerificationSubject,
  config: EmailVerificationPolicy,
  now: Date = new Date(),
): boolean {
  return emailVerificationStatus(user, config, now).lockout
}

export function assertEmailVerificationUnlocked(
  user: EmailVerificationSubject,
  config: EmailVerificationPolicy,
  now: Date = new Date(),
): void {
  if (isEmailVerificationLockout(user, config, now)) {
    throw new AuthvoraError('EMAIL_NOT_VERIFIED_LOCKOUT', LOCKOUT_MESSAGE)
  }
}
