import { randomInt, randomUUID } from 'node:crypto'
import { AuthAttemptGuard, rateLimited } from '../abuse/guard.js'
import type { ResolvedConfig } from '../config.js'
import { deliverMail } from '../mail/deliver.js'
import { AuthvoraError, isAuthvoraError, sanitizeDbError } from '../errors.js'
import { hashToken, hashesEqual } from '../identity/jwt.js'
import { IdentityRepository } from '../identity/repository.js'
import type { IdentityService } from '../identity/service.js'
import type { AuthvoraEvent, AuthvoraUser, IssuedSession, RequestContext } from '../identity/types.js'
import { emailOtpUsable } from '../oauth/login-methods.js'
import type { TenantEffect } from '../tenancy/lifecycle.js'
import type { AuthvoraStore } from '../storage/store.js'
import { EmailOtpRepository } from './repository.js'

export const EMAIL_OTP_TTL_MS = 5 * 60 * 1000
export const EMAIL_OTP_MAX_ATTEMPTS = 5
const GENERIC = 'If an account exists for that email, a sign-in code will be sent.'

export class EmailOtpService {
  private readonly repo: EmailOtpRepository
  private readonly users: IdentityRepository
  private readonly abuse: AuthAttemptGuard

  constructor(
    store: AuthvoraStore,
    private readonly config: ResolvedConfig,
    private readonly identity: IdentityService,
  ) {
    this.repo = new EmailOtpRepository(store)
    this.users = new IdentityRepository(store)
    this.abuse = new AuthAttemptGuard(store, config)
  }

  async request(emailInput: unknown, context: RequestContext = {}): Promise<{ message: string }> {
    this.#assertReady()
    const email = normalizeEmail(emailInput)
    await this.abuse.captcha('otp', context, email)
    const decision = await this.abuse.record('otp', email, context.ip)
    if (!email || decision.locked) return { message: GENERIC }
    const user = await this.users.findUserByEmail(email)
    const eligible = Boolean(user && !user.deletedAt && !user.blacklisted)
    if (!eligible && !this.config.emailOtpAllowSignup) return { message: GENERIC }
    if (!eligible && this.config.signupMode === 'inviteOnly') return { message: GENERIC }
    const now = this.config.now()
    const iso = now.toISOString()
    const code = randomInt(0, 1_000_000).toString().padStart(6, '0')
    const expiresAt = new Date(now.getTime() + EMAIL_OTP_TTL_MS).toISOString()
    const events: AuthvoraEvent[] = []
    try {
      await this.repo.transaction(async () => {
        await this.repo.invalidateOpen(email, iso)
        await this.repo.insert({
          id: randomUUID(),
          email,
          codeHash: hashToken(code),
          expiresAt,
          ip: context.ip ?? null,
          createdAt: iso,
        })
        if (user && eligible) {
          const requested = this.#event('email_otp.requested', user.id, iso, { email })
          await this.users.audit(requested, context)
          events.push(requested)
        }
        await deliverMail(this.config, {
          type: 'email_otp',
          to: email,
          locale: user?.preferredLanguage ?? null,
          data: {
            firstName: user?.firstName ?? null,
            lastName: user?.lastName ?? null,
            token: code,
            expiresAt,
          },
        })
      })
    } catch (error) {
      if (isAuthvoraError(error) && error.code === 'EMAIL_SEND_FAILED') return { message: GENERIC }
      rethrow(error)
    }
    await this.#flush(events)
    return { message: GENERIC }
  }

  async verify(
    input: { email?: unknown; code?: unknown; acceptedTermsAndPrivacy?: unknown },
    context: RequestContext = {},
  ): Promise<IssuedSession> {
    this.#assertReady()
    const email = normalizeEmail(input.email)
    const code = typeof input.code === 'string' ? input.code.trim() : ''
    if (!email || !/^\d{6}$/.test(code)) {
      const failed = await this.abuse.record('otp', email, context.ip)
      if (failed.locked) throw rateLimited(failed)
      throw new AuthvoraError('EMAIL_OTP_INVALID', 'Email code is invalid.')
    }
    const presented = hashToken(code)
    const blocked = await this.abuse.blocked('otp', email, context.ip)
    const iso = this.config.now().toISOString()
    const row = await this.repo.latestOpen(email)
    if (blocked.locked) {
      hashesEqual(presented, row?.codeHash ?? hashToken('000000'))
      throw rateLimited(blocked)
    }
    if (!row) {
      hashesEqual(presented, hashToken('000000'))
      const failed = await this.abuse.record('otp', email, context.ip)
      if (failed.locked) throw rateLimited(failed)
      throw new AuthvoraError('EMAIL_OTP_INVALID', 'Email code is invalid.')
    }
    if (row.expiresAt <= iso) {
      hashesEqual(presented, row.codeHash)
      const failed = await this.abuse.record('otp', email, context.ip)
      if (failed.locked) throw rateLimited(failed)
      throw new AuthvoraError('EMAIL_OTP_EXPIRED', 'Email code is expired.')
    }
    if (row.attempts >= EMAIL_OTP_MAX_ATTEMPTS || !hashesEqual(row.codeHash, presented)) {
      const attempts = row.attempts + 1
      await this.repo.noteFailure(row.id, attempts, attempts >= EMAIL_OTP_MAX_ATTEMPTS ? iso : null)
      const failed = await this.abuse.record('otp', email, context.ip)
      if (failed.locked) throw rateLimited(failed)
      throw new AuthvoraError('EMAIL_OTP_INVALID', 'Email code is invalid.')
    }
    let user = await this.users.findUserByEmail(email)
    if (!user) {
      if (!this.config.emailOtpAllowSignup) {
        await this.repo.consume(row.id, iso)
        throw new AuthvoraError('EMAIL_OTP_INVALID', 'Email code is invalid.')
      }
      if (this.config.signupMode === 'inviteOnly') {
        await this.repo.consume(row.id, iso)
        throw new AuthvoraError('SIGNUP_INVITE_ONLY', 'Signup requires an invite.')
      }
      if (this.config.requireAcceptedTerms && input.acceptedTermsAndPrivacy !== true) {
        throw new AuthvoraError('LEGAL_ACCEPTANCE_REQUIRED', 'Terms and privacy acceptance is required.')
      }
    }
    const consumed = await this.repo.consume(row.id, iso)
    if (!consumed) throw new AuthvoraError('EMAIL_OTP_INVALID', 'Email code is invalid.')
    const events: AuthvoraEvent[] = []
    const effects: TenantEffect[] = []
    let created: AuthvoraUser | undefined
    if (!user) {
      const draft = blankUser(randomUUID(), email, input.acceptedTermsAndPrivacy === true ? iso : null, iso)
      try {
        await this.users.insertUser({
          id: draft.id,
          email: draft.email,
          firstName: null,
          lastName: null,
          preferredLanguage: null,
          termsAcceptedAt: draft.termsAcceptedAt,
          emailVerifiedAt: iso,
          verificationTokenHash: null,
          verificationExpiresAt: null,
          verificationSentAt: null,
          createdAt: iso,
        })
      } catch (error) {
        rethrow(error)
      }
      user = { ...draft, emailVerifiedAt: iso }
      created = user
      const createdEvent = this.#event('user.created', user.id, iso, { email })
      await this.users.audit(createdEvent, context)
      events.push(createdEvent)
      events.push(...(await this.identity.provisionPersonalTenant(user, context, effects)))
    }
    if (!accountActive(user)) throw new AuthvoraError('ACCOUNT_DISABLED', 'This account cannot sign in.')
    await this.abuse.clear('otp', email)
    const verified = this.#event('email_otp.verified', user.id, iso, { email })
    await this.users.audit(verified, context)
    events.push(verified)
    try {
      return await this.identity.finishPrimaryAuth(user, ['email_otp'], context, { events, created })
    } finally {
      await this.identity.runTenantEffects(effects)
    }
  }

  #assertReady(): void {
    if (!this.config.features.includes('email-otp')) throw new AuthvoraError('FEATURE_DISABLED', 'Feature email-otp is not enabled.')
    if (!emailOtpUsable(this.config)) throw new AuthvoraError('LOGIN_METHOD_DISABLED', 'Login method email_otp is not enabled.')
  }

  #event(event: AuthvoraEvent['event'], userId: string, timestamp: string, extra: Partial<AuthvoraEvent> = {}): AuthvoraEvent {
    return { schemaVersion: 1, eventId: randomUUID(), event, timestamp, userId, ...extra }
  }

  async #flush(events: AuthvoraEvent[]): Promise<void> {
    if (!this.config.hooks.onEvent) return
    for (const event of events) await this.config.hooks.onEvent(event)
  }
}

function normalizeEmail(value: unknown): string | null {
  if (typeof value !== 'string') return null
  const email = value.trim().toLowerCase()
  if (email.length < 3 || email.length > 320 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return null
  return email
}

function blankUser(id: string, email: string, termsAcceptedAt: string | null, iso: string): AuthvoraUser {
  return {
    id,
    email,
    firstName: null,
    lastName: null,
    preferredLanguage: null,
    termsAcceptedAt,
    emailVerifiedAt: null,
    disabled: false,
    deletedAt: null,
    blacklisted: false,
    isAdmin: false,
    createdAt: iso,
    updatedAt: iso,
  }
}

function accountActive(user: AuthvoraUser): boolean {
  return !user.disabled && !user.blacklisted && user.deletedAt === null
}

function rethrow(error: unknown): never {
  if (isAuthvoraError(error)) throw error
  const message = error instanceof Error ? error.message : String(error)
  if (/unique|duplicate/i.test(message) && /email/i.test(message)) {
    throw new AuthvoraError('EMAIL_IN_USE', 'An account with that email already exists.')
  }
  if (/no such table|does not exist|doesn't exist/i.test(message) && /authvora_/i.test(message)) {
    throw new AuthvoraError('MIGRATIONS_PENDING', 'Run migrate before using identity methods.')
  }
  throw sanitizeDbError(error)
}
