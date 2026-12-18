import { randomBytes, randomUUID } from 'node:crypto'
import { AuthAttemptGuard, accountLocked, rateLimited } from '../abuse/guard.js'
import { requireJwtSigner, type ResolvedConfig } from '../config.js'
import { emailVerificationStatus } from '../email/lockout.js'
import { AuthvoraError, isAuthvoraError, sanitizeDbError } from '../errors.js'
import type { FeatureId } from '../features/registry.js'
import { deliverMail } from '../mail/deliver.js'
import { hashToken, hashesEqual, readToken, signToken, type JwtSigner, type TokenClaims } from './jwt.js'
import { ARGON2_MAX_BYTES, evaluatePassword, hashPassword, maxPasswordBytes, needsRehash, passwordTooLong, passwordsMatch, type PasswordHashOptions } from './password.js'
import { IdentityRepository, type PasswordResetRecord } from './repository.js'
import type { AuthvoraStore } from '../storage/store.js'
import { beginMfaChallenge, type MfaChallenge } from '../totp/gate.js'
import { MfaRepository, TotpRepository } from '../totp/repository.js'
import {
  acceptPreparedInvite,
  lookupTenantAccess,
  prepareInvite,
  provisionPersonalTenant,
  readActiveTenant,
  resolveSessionTenant,
  type TenantEffect,
} from '../tenancy/lifecycle.js'
import { TenancyRepository } from '../tenancy/repository.js'
import { cleanInviteToken, cleanTenantId } from '../tenancy/text.js'
import type {
  AuthvoraEvent,
  AuthvoraEventName,
  AuthvoraMail,
  AuthvoraMailType,
  AuthvoraUser,
  EmailChangeRequest,
  EmailChangeRequestResult,
  ChangePasswordInput,
  CreateSessionInput,
  IssuedSession,
  LoginInput,
  PasswordResetInput,
  RequestContext,
  SessionResult,
  SessionSummary,
  SignupInput,
  UpdateProfileInput,
  VerificationSendResult,
  VerifiedAccess,
} from './types.js'

const RESET_MESSAGE = 'If an account exists for that email, a password reset link will be sent.'
const VERIFY_SENT_MESSAGE = 'A new verification link has been sent.'
const INVALID_CREDENTIALS_MESSAGE = 'Invalid email or password.'
const SESSION_EXPIRED_MESSAGE = 'Session expired.'
const SESSION_REVOKED_MESSAGE = 'Session revoked.'
const ACCOUNT_DISABLED_MESSAGE = 'This account cannot sign in.'
const PROTECTED_SESSION_KEYS = new Set(['accessToken', 'refreshToken', 'user', 'sessionId'])

type RefreshOutcome =
  | { kind: 'ok'; session: SessionResult }
  | { kind: 'expired' }
  | { kind: 'revoked' }
  | { kind: 'disabled' }

export class IdentityService {
  private readonly repo: IdentityRepository
  private readonly tenancy: TenancyRepository
  private readonly totpSecrets: TotpRepository
  private readonly mfaTokens: MfaRepository
  private readonly abuse: AuthAttemptGuard

  constructor(
    store: AuthvoraStore,
    private readonly config: ResolvedConfig,
  ) {
    this.repo = new IdentityRepository(store)
    this.tenancy = new TenancyRepository(store)
    this.totpSecrets = new TotpRepository(store)
    this.mfaTokens = new MfaRepository(store)
    this.abuse = new AuthAttemptGuard(store, config)
  }

  async signup(input: SignupInput, context: RequestContext = {}): Promise<IssuedSession> {
    const secret = this.#secret()
    this.#assertPasswordMethod()
    const tenancyOn = this.config.features.includes('tenancy')
    if (!tenancyOn && this.config.signupMode === 'inviteOnly') {
      throw new AuthvoraError('SIGNUP_INVITE_ONLY', 'Signup requires an invite.')
    }
    if (!tenancyOn && hasInviteField(input?.inviteToken)) {
      throw new AuthvoraError('FEATURE_DISABLED', 'Feature tenancy is not enabled.')
    }
    const inviteToken = tenancyOn ? readInviteField(input?.inviteToken) : null
    if (tenancyOn && this.config.signupMode === 'inviteOnly' && !inviteToken) {
      throw new AuthvoraError('SIGNUP_INVITE_ONLY', 'Signup requires an invite.')
    }
    const email = normalizeEmail(input?.email)
    if (!email) throw new AuthvoraError('INVALID_INPUT', 'Email is invalid.')
    const password = typeof input?.password === 'string' ? input.password : ''
    if (typeof input?.password !== 'string') throw new AuthvoraError('INVALID_INPUT', 'Password is required.')
    const passwordOptions = passwordHashOptions(this.config)
    const policy = evaluatePassword(password, this.config.passwordPolicy, maxPasswordBytes(passwordOptions.algorithm))
    if (!policy.valid) {
      throw new AuthvoraError('PASSWORD_TOO_WEAK', 'Password does not meet the policy.', { missing: policy.missing })
    }
    const accepted = input.acceptedTermsAndPrivacy === true
    if (this.config.requireAcceptedTerms && !accepted) {
      throw new AuthvoraError('LEGAL_ACCEPTANCE_REQUIRED', 'Terms and privacy acceptance is required.')
    }
    await this.abuse.captcha('signup', context, email)
    const profile = profileFields(input)
    const now = this.config.now()
    const iso = now.toISOString()
    const draft: AuthvoraUser = {
      id: randomUUID(),
      email,
      firstName: profile.firstName,
      lastName: profile.lastName,
      preferredLanguage: profile.preferredLanguage,
      termsAcceptedAt: accepted ? iso : null,
      emailVerifiedAt: null,
      disabled: false,
      deletedAt: null,
      blacklisted: false,
      isAdmin: false,
      createdAt: iso,
      updatedAt: iso,
    }
    const verification = this.#verificationForSignup(draft, now, iso)
    const user: AuthvoraUser = { ...draft, emailVerifiedAt: verification.emailVerifiedAt }
    const stagedInvite = inviteToken ? await prepareInvite(this.tenancy, this.config, hashToken(inviteToken), email, hashToken(inviteToken)) : undefined
    const events: AuthvoraEvent[] = []
    const effects: TenantEffect[] = []
    const outcome: { session?: SessionResult; challenge?: MfaChallenge } = {}
    let createdUser: AuthvoraUser | undefined = user
    let countLoginFailure = false
    try {
      await this.repo.transaction(async () => {
        const existing = await this.repo.findUserByEmail(email)
        if (existing) {
          const stored = await this.repo.activePasswordHash(existing.id)
          const matches = await passwordsMatch(password, stored, passwordOptions)
          if (stagedInvite || !this.#canRefreshUnverified(existing)) {
            throw new AuthvoraError('EMAIL_IN_USE', 'An account with that email already exists.')
          }
          const blocked = await this.abuse.blocked('login', email, context.ip)
          if (blocked.locked) throw accountLocked(blocked)
          if (!matches) {
            countLoginFailure = true
            throw new AuthvoraError('EMAIL_IN_USE', 'An account with that email already exists.')
          }
          const sentAt = await this.repo.emailVerificationSentAt(existing.id)
          const retryAfterSeconds = cooldownRemaining(sentAt, now, this.config.emailVerification.resendCooldownSeconds)
          if (retryAfterSeconds > 0) {
            throw new AuthvoraError('RESEND_COOLDOWN', 'Verification email was sent recently.', { retryAfterSeconds })
          }
          const token = randomToken()
          const expiresAt = new Date(now.getTime() + this.config.emailVerification.tokenTtlHours * 3_600_000).toISOString()
          await this.repo.setEmailVerification(existing.id, hashToken(token), expiresAt, iso)
          await deliverMail(this.config, this.#mail(existing, 'email_verification', { token, expiresAt }))
          await this.abuse.clear('login', email)
          const issued = await this.#issueOrChallenge(existing, context, ['password'], secret, events)
          outcome.session = issued.session
          outcome.challenge = issued.challenge
          createdUser = undefined
          return
        }
        await this.repo.insertUser({
          id: user.id,
          email: user.email,
          firstName: user.firstName,
          lastName: user.lastName,
          preferredLanguage: user.preferredLanguage,
          termsAcceptedAt: user.termsAcceptedAt,
          emailVerifiedAt: user.emailVerifiedAt,
          verificationTokenHash: verification.tokenHash,
          verificationExpiresAt: verification.expiresAt,
          verificationSentAt: verification.sentAt,
          createdAt: iso,
        })
        const passwordHash = await hashPassword(password, passwordOptions)
        await this.repo.insertActivePassword(user.id, randomUUID(), passwordHash, iso, this.config.passwordHistoryLimit)
        const created = this.#event('user.created', user.id, iso, { email: user.email })
        await this.repo.audit(created, context)
        events.push(created)
        const personal = await this.provisionPersonalTenant(user, context, effects)
        events.push(...personal)
        if (stagedInvite) {
          const accepted = await acceptPreparedInvite(
            this.tenancy,
            this.config,
            stagedInvite,
            user,
            context,
            (event, ctx) => this.repo.audit(event, ctx),
            effects,
          )
          events.push(...accepted.events)
        }
        const issued = await this.#issueOrChallenge(user, context, ['password'], secret, events, stagedInvite?.tenantId ?? null)
        outcome.session = issued.session
        outcome.challenge = issued.challenge
        if (verification.mail) await deliverMail(this.config, verification.mail)
      })
    } catch (error) {
      if (countLoginFailure) {
        const failed = await this.abuse.record('login', email, context.ip)
        if (failed.locked) throw accountLocked(failed)
      }
      rethrow(error)
    }
    return this.#complete(events, outcome.session, outcome.challenge, createdUser, effects)
  }

  async login(input: LoginInput, context: RequestContext = {}): Promise<IssuedSession> {
    const secret = this.#secret()
    this.#assertPasswordMethod()
    const email = normalizeEmail(input?.email)
    const password = typeof input?.password === 'string' ? input.password : ''
    await this.abuse.captcha('login', context, email)
    const passwordOptions = passwordHashOptions(this.config)
    if (!email || typeof input?.password !== 'string' || password.length === 0 || passwordTooLong(password, ARGON2_MAX_BYTES)) {
      await passwordsMatch(password, undefined, passwordOptions)
      throw new AuthvoraError('INVALID_CREDENTIALS', INVALID_CREDENTIALS_MESSAGE)
    }
    const blocked = await this.abuse.blocked('login', email, context.ip)
    const user = await this.repo.findUserByEmail(email)
    const passwordHash = user ? await this.repo.activePasswordHash(user.id) : undefined
    const matches = await passwordsMatch(password, passwordHash, passwordOptions)
    if (blocked.locked) throw accountLocked(blocked)
    if (!user || !passwordHash || !matches) {
      const failed = await this.abuse.record('login', email, context.ip)
      if (failed.locked) throw accountLocked(failed)
      throw new AuthvoraError('INVALID_CREDENTIALS', INVALID_CREDENTIALS_MESSAGE)
    }
    if (!accountActive(user)) throw new AuthvoraError('ACCOUNT_DISABLED', ACCOUNT_DISABLED_MESSAGE)
    const events: AuthvoraEvent[] = []
    const outcome: { session?: SessionResult; challenge?: MfaChallenge } = {}
    try {
      await this.repo.transaction(async () => {
        await this.abuse.clear('login', email)
        if (passwordHash && needsRehash(passwordHash, passwordOptions, password)) {
          const upgraded = await hashPassword(password, passwordOptions)
          await this.repo.insertActivePassword(user.id, randomUUID(), upgraded, this.config.now().toISOString(), this.config.passwordHistoryLimit)
        }
        const issued = await this.#issueOrChallenge(user, context, ['password'], secret, events)
        outcome.session = issued.session
        outcome.challenge = issued.challenge
      })
    } catch (error) {
      rethrow(error)
    }
    return this.#complete(events, outcome.session, outcome.challenge)
  }

  async updateProfile(userId: string, input: UpdateProfileInput): Promise<AuthvoraUser> {
    if (typeof userId !== 'string' || userId.trim() === '') throw new AuthvoraError('INVALID_INPUT', 'User id is required.')
    const patch = parseProfilePatch(input, this.#feature('email-change'))
    const user = await this.repo.findUserById(userId)
    if (!user) throw new AuthvoraError('INVALID_INPUT', 'User not found.')
    if (!accountActive(user)) throw new AuthvoraError('ACCOUNT_DISABLED', ACCOUNT_DISABLED_MESSAGE)
    if (patch.fields.length === 0) return user
    const iso = this.config.now().toISOString()
    let updated: AuthvoraUser | undefined
    const event = this.#event('user.updated', user.id, iso, { fields: patch.fields })
    try {
      await this.repo.transaction(async () => {
        updated = await this.repo.updateProfile(user.id, patch.values, iso)
        await this.repo.audit(event)
      })
    } catch (error) {
      rethrow(error)
    }
    await this.#flush([event])
    if (!updated) throw new AuthvoraError('INVALID_INPUT', 'User not found.')
    return updated
  }

  async get(userId: string): Promise<AuthvoraUser | null> {
    if (typeof userId !== 'string' || userId.trim() === '') return null
    return (await this.repo.findUserById(userId)) ?? null
  }

  async changePassword(input: ChangePasswordInput): Promise<{ ok: true }> {
    this.#secret()
    if (!input || typeof input.userId !== 'string' || input.userId.trim() === '') {
      throw new AuthvoraError('INVALID_INPUT', 'User id is required.')
    }
    if (typeof input.currentPassword !== 'string' || typeof input.newPassword !== 'string') {
      throw new AuthvoraError('INVALID_INPUT', 'Password is required.')
    }
    const passwordOptions = passwordHashOptions(this.config)
    const policy = evaluatePassword(input.newPassword, this.config.passwordPolicy, maxPasswordBytes(passwordOptions.algorithm))
    if (!policy.valid) {
      throw new AuthvoraError('PASSWORD_TOO_WEAK', 'Password does not meet the policy.', { missing: policy.missing })
    }
    const user = await this.repo.findUserById(input.userId)
    const passwordHash = user ? await this.repo.activePasswordHash(user.id) : undefined
    const matches = await passwordsMatch(input.currentPassword, passwordHash, passwordOptions)
    if (!user || !passwordHash || !matches) throw new AuthvoraError('INVALID_CREDENTIALS', 'Current password is incorrect.')
    if (!accountActive(user)) throw new AuthvoraError('ACCOUNT_DISABLED', ACCOUNT_DISABLED_MESSAGE)
    const nextHash = await hashPassword(input.newPassword, passwordOptions)
    const iso = this.config.now().toISOString()
    const events: AuthvoraEvent[] = []
    try {
      await this.repo.transaction(async () => {
        await this.repo.insertActivePassword(user.id, randomUUID(), nextHash, iso, this.config.passwordHistoryLimit)
        const revoked = await this.repo.revokeAllForUser(user.id, iso)
        const changed = this.#event('password.changed', user.id, iso)
        await this.repo.audit(changed)
        events.push(changed)
        if (revoked > 0) {
          const cleared = this.#event('session.revoked', user.id, iso, { reason: 'password_changed' })
          await this.repo.audit(cleared)
          events.push(cleared)
        }
      })
    } catch (error) {
      rethrow(error)
    }
    await this.#flush(events)
    return { ok: true }
  }

  async createSession(input: CreateSessionInput): Promise<IssuedSession> {
    const secret = this.#secret()
    if (!input || typeof input.userId !== 'string' || input.userId.trim() === '') {
      throw new AuthvoraError('INVALID_INPUT', 'User id is required.')
    }
    const user = await this.repo.findUserById(input.userId)
    if (!user) throw new AuthvoraError('INVALID_INPUT', 'User not found.')
    if (!accountActive(user)) throw new AuthvoraError('ACCOUNT_DISABLED', ACCOUNT_DISABLED_MESSAGE)
    const events: AuthvoraEvent[] = []
    let session: SessionResult | undefined
    try {
      await this.repo.transaction(async () => {
        session = await this.#mint(user, input, cleanAmr(input.amr), secret, events)
      })
    } catch (error) {
      rethrow(error)
    }
    if (!session) throw new AuthvoraError('DATABASE_UNREACHABLE', 'Database connection failed.')
    return this.#finish(events, session)
  }

  async finishPrimaryAuth(
    user: AuthvoraUser,
    amr: string[],
    context: RequestContext = {},
    prior: { events?: AuthvoraEvent[]; created?: AuthvoraUser } = {},
  ): Promise<IssuedSession> {
    const secret = this.#secret()
    if (!accountActive(user)) throw new AuthvoraError('ACCOUNT_DISABLED', ACCOUNT_DISABLED_MESSAGE)
    const events = [...(prior.events ?? [])]
    const outcome: { session?: SessionResult; challenge?: MfaChallenge } = {}
    try {
      await this.repo.transaction(async () => {
        const issued = await this.#issueOrChallenge(user, context, cleanAmr(amr), secret, events)
        outcome.session = issued.session
        outcome.challenge = issued.challenge
      })
    } catch (error) {
      rethrow(error)
    }
    return this.#complete(events, outcome.session, outcome.challenge, prior.created)
  }

  async refresh(refreshToken: string, context: RequestContext = {}): Promise<IssuedSession> {
    const secret = this.#secret()
    const token = typeof refreshToken === 'string' ? refreshToken.trim() : ''
    if (!token) throw new AuthvoraError('SESSION_EXPIRED', SESSION_EXPIRED_MESSAGE)
    const read = readToken(token, secret, this.config.now())
    if (!read.ok || read.claims.use !== 'refresh' || read.expired) {
      throw new AuthvoraError('SESSION_EXPIRED', SESSION_EXPIRED_MESSAGE)
    }
    const events: AuthvoraEvent[] = []
    const outcome: { current: RefreshOutcome } = { current: { kind: 'revoked' } }
    try {
      await this.repo.transaction(async () => {
        outcome.current = await this.#rotate(read.claims, token, secret, context, events)
      })
    } catch (error) {
      rethrow(error)
    }
    await this.#flush(events)
    if (outcome.current.kind === 'ok') return this.#finish([], outcome.current.session)
    if (outcome.current.kind === 'expired') throw new AuthvoraError('SESSION_EXPIRED', SESSION_EXPIRED_MESSAGE)
    if (outcome.current.kind === 'disabled') throw new AuthvoraError('ACCOUNT_DISABLED', ACCOUNT_DISABLED_MESSAGE)
    throw new AuthvoraError('SESSION_REVOKED', SESSION_REVOKED_MESSAGE)
  }

  async logout(token: string, context: RequestContext = {}): Promise<{ ok: true }> {
    const secret = this.#secret()
    if (typeof token !== 'string' || token.trim() === '') return { ok: true }
    const trimmed = token.trim()
    const read = readToken(trimmed, secret, this.config.now())
    if (!read.ok || read.expired) return { ok: true }
    const events: AuthvoraEvent[] = []
    try {
      await this.repo.transaction(async () => {
        const session = await this.repo.findSession(read.claims.sid)
        if (!session || session.userId !== read.claims.sub || session.disabled) return
        if (read.claims.use === 'access') {
          const access = await this.repo.findAccessByHash(hashToken(trimmed))
          if (!access || access.sessionId !== session.id) return
        } else if (read.claims.use !== 'refresh') return
        const revoked = await this.repo.revokeSession(session.id, this.config.now().toISOString())
        if (!revoked) return
        const event = this.#event('session.revoked', session.userId, this.config.now().toISOString(), {
          sessionId: session.id,
          reason: 'logout',
        })
        await this.repo.audit(event, context)
        events.push(event)
      })
    } catch (error) {
      rethrow(error)
    }
    await this.#flush(events)
    return { ok: true }
  }

  async verifyAccess(accessToken: string, options?: { tenantId?: string | null }): Promise<VerifiedAccess> {
    const secret = this.#secret()
    const token = typeof accessToken === 'string' ? accessToken.trim() : ''
    if (!token) throw new AuthvoraError('SESSION_EXPIRED', SESSION_EXPIRED_MESSAGE)
    const read = readToken(token, secret, this.config.now())
    if (!read.ok || read.claims.use !== 'access' || read.expired) {
      throw new AuthvoraError('SESSION_EXPIRED', SESSION_EXPIRED_MESSAGE)
    }
    const access = await this.repo.findAccessByHash(hashToken(token))
    if (!access || access.sessionId !== read.claims.sid) throw new AuthvoraError('SESSION_REVOKED', SESSION_REVOKED_MESSAGE)
    const nowIso = this.config.now().toISOString()
    if (access.expiresAt <= nowIso) throw new AuthvoraError('SESSION_EXPIRED', SESSION_EXPIRED_MESSAGE)
    const session = await this.repo.findSession(access.sessionId)
    if (!session || session.disabled || session.userId !== read.claims.sub) {
      throw new AuthvoraError('SESSION_REVOKED', SESSION_REVOKED_MESSAGE)
    }
    if (session.expiresAt <= nowIso) throw new AuthvoraError('SESSION_EXPIRED', SESSION_EXPIRED_MESSAGE)
    const user = await this.repo.findUserById(session.userId)
    if (!user || !accountActive(user)) throw new AuthvoraError('ACCOUNT_DISABLED', ACCOUNT_DISABLED_MESSAGE)
    const placement = await this.#verifiedTenant(user.id, read.claims.tid ?? session.activeTenantId, options?.tenantId)
    const verified: VerifiedAccess = { user, sessionId: session.id, tenantId: placement.tenantId, role: placement.role }
    if (this.#feature('email-verification')) {
      const status = emailVerificationStatus(user, this.config.emailVerification, this.config.now())
      verified.emailVerificationLockout = status.lockout
      verified.emailVerificationHoursRemaining = status.hoursRemaining
    }
    return verified
  }

  async sendVerification(accessToken: string): Promise<VerificationSendResult> {
    this.#requireFeature('email-verification')
    if (this.config.skipEmailVerification) throw new AuthvoraError('INVALID_INPUT', 'Email verification is not required.')
    const verified = await this.verifyAccess(accessToken)
    if (verified.user.emailVerifiedAt) throw new AuthvoraError('INVALID_INPUT', 'Email is already verified.')
    const now = this.config.now()
    const iso = now.toISOString()
    const cooldown = this.config.emailVerification.resendCooldownSeconds
    const token = randomToken()
    const expiresAt = new Date(now.getTime() + this.config.emailVerification.tokenTtlHours * 3_600_000).toISOString()
    try {
      await this.repo.transaction(async () => {
        const user = await this.repo.findUserById(verified.user.id)
        if (!user || !accountActive(user)) throw new AuthvoraError('ACCOUNT_DISABLED', ACCOUNT_DISABLED_MESSAGE)
        if (user.emailVerifiedAt) throw new AuthvoraError('INVALID_INPUT', 'Email is already verified.')
        const sentAt = await this.repo.emailVerificationSentAt(user.id)
        const retryAfterSeconds = cooldownRemaining(sentAt, now, cooldown)
        if (retryAfterSeconds > 0) {
          throw new AuthvoraError('RESEND_COOLDOWN', 'Verification email was sent recently.', { retryAfterSeconds })
        }
        await this.repo.setEmailVerification(user.id, hashToken(token), expiresAt, iso)
        await deliverMail(this.config, this.#mail(user, 'email_verification', { token, expiresAt }))
      })
    } catch (error) {
      rethrow(error)
    }
    return { message: VERIFY_SENT_MESSAGE, retryAfterSeconds: cooldown }
  }

  async confirmEmail(token: string, context: RequestContext = {}): Promise<IssuedSession> {
    this.#requireFeature('email-verification')
    const secret = this.#secret()
    const raw = cleanOpaqueToken(token)
    if (!raw) throw new AuthvoraError('INVALID_VERIFICATION_TOKEN', 'Verification link is invalid or expired.')
    const tokenHash = hashToken(raw)
    const now = this.config.now()
    const iso = now.toISOString()
    const events: AuthvoraEvent[] = []
    const outcome: { session?: SessionResult; challenge?: MfaChallenge } = {}
    let welcome: AuthvoraUser | undefined
    try {
      await this.repo.transaction(async () => {
        const found = await this.repo.findEmailVerification(tokenHash)
        if (!found || !found.expiresAt || found.expiresAt <= iso || !hashesEqual(found.tokenHash, tokenHash)) {
          throw new AuthvoraError('INVALID_VERIFICATION_TOKEN', 'Verification link is invalid or expired.')
        }
        if (!accountActive(found.user)) throw new AuthvoraError('ACCOUNT_DISABLED', ACCOUNT_DISABLED_MESSAGE)
        const marked = await this.repo.consumeEmailVerification(found.user.id, tokenHash, iso)
        if (!marked) throw new AuthvoraError('INVALID_VERIFICATION_TOKEN', 'Verification link is invalid or expired.')
        const user = { ...found.user, emailVerifiedAt: iso, updatedAt: iso }
        const event = this.#event('email.verified', user.id, iso)
        await this.repo.audit(event)
        events.push(event)
        welcome = user
        const issued = await this.#issueOrChallenge(user, context, [], secret, events)
        outcome.session = issued.session
        outcome.challenge = issued.challenge
      })
    } catch (error) {
      rethrow(error)
    }
    if (welcome) {
      try {
        await deliverMail(this.config, this.#mail(welcome, 'email_verified'))
      } catch {
        // A failed notice does not undo a confirmed address.
      }
    }
    return this.#complete(events, outcome.session, outcome.challenge)
  }

  async requestEmailChange(
    accessToken: string,
    input: EmailChangeRequest,
    context: RequestContext = {},
  ): Promise<EmailChangeRequestResult> {
    this.#requireFeature('email-change')
    const verified = await this.verifyAccess(accessToken)
    const nextEmail = normalizeEmail(input?.email)
    if (!nextEmail) throw new AuthvoraError('INVALID_INPUT', 'Email is required.')
    if (nextEmail === verified.user.email) throw new AuthvoraError('INVALID_INPUT', 'That is already the email on this account.')
    const taken = await this.repo.findUserByEmail(nextEmail)
    if (taken && taken.id !== verified.user.id) throw new AuthvoraError('EMAIL_IN_USE', 'An account with that email already exists.')
    const decision = await this.abuse.record('email_change', verified.user.email, context.ip)
    if (decision.locked) throw rateLimited(decision)
    const passwordHash = await this.repo.activePasswordHash(verified.user.id)
    if (passwordHash) {
      if (typeof input?.currentPassword !== 'string' || input.currentPassword.length === 0) {
        throw new AuthvoraError('INVALID_INPUT', 'Current password is required.')
      }
      const matches = await passwordsMatch(input.currentPassword, passwordHash, passwordHashOptions(this.config))
      if (!matches) throw new AuthvoraError('INVALID_CREDENTIALS', 'Current password is incorrect.')
    }
    const now = this.config.now()
    const iso = now.toISOString()
    const cooldown = this.config.emailChange.resendCooldownSeconds
    const pending = await this.repo.findEmailChangeByUser(verified.user.id)
    const retryAfterSeconds = cooldownRemaining(pending?.createdAt ?? null, now, cooldown)
    if (retryAfterSeconds > 0) {
      throw new AuthvoraError('RESEND_COOLDOWN', 'Email change was requested recently.', { retryAfterSeconds })
    }
    const token = randomToken()
    const expiresAt = new Date(now.getTime() + this.config.emailChange.ttlHours * 3_600_000).toISOString()
    const events: AuthvoraEvent[] = []
    try {
      await this.repo.transaction(async () => {
        const user = await this.repo.findUserById(verified.user.id)
        if (!user || !accountActive(user)) throw new AuthvoraError('ACCOUNT_DISABLED', ACCOUNT_DISABLED_MESSAGE)
        if (user.email === nextEmail) throw new AuthvoraError('INVALID_INPUT', 'That is already the email on this account.')
        const stillTaken = await this.repo.findUserByEmail(nextEmail)
        if (stillTaken && stillTaken.id !== user.id) throw new AuthvoraError('EMAIL_IN_USE', 'An account with that email already exists.')
        const current = await this.repo.findEmailChangeByUser(user.id)
        const wait = cooldownRemaining(current?.createdAt ?? null, now, cooldown)
        if (wait > 0) throw new AuthvoraError('RESEND_COOLDOWN', 'Email change was requested recently.', { retryAfterSeconds: wait })
        await this.repo.replaceEmailChange({
          id: randomUUID(),
          userId: user.id,
          newEmail: nextEmail,
          tokenHash: hashToken(token),
          expiresAt,
          createdAt: iso,
        })
        const event = this.#event('email.change_requested', user.id, iso)
        await this.repo.audit(event)
        events.push(event)
        await deliverMail(this.config, this.#addressMail(user, nextEmail, 'email_change', { token, expiresAt }))
        await deliverMail(this.config, this.#addressMail(user, user.email, 'email_change_notice', { newEmail: nextEmail }))
      })
    } catch (error) {
      rethrow(error)
    }
    await this.#flush(events)
    return { ok: true, retryAfterSeconds: cooldown }
  }

  async confirmEmailChange(input: { token?: unknown }, context: RequestContext = {}): Promise<{ ok: true }> {
    this.#requireFeature('email-change')
    const raw = cleanOpaqueToken(input?.token)
    if (!raw) {
      await this.#countBadEmailChange(null, context)
      throw new AuthvoraError('INVALID_EMAIL_CHANGE_TOKEN', 'Email change link is invalid or expired.')
    }
    const tokenHash = hashToken(raw)
    const iso = this.config.now().toISOString()
    const found = await this.repo.findEmailChangeByHash(tokenHash)
    if (!found?.user || found.expiresAt <= iso || !hashesEqual(found.tokenHash, tokenHash)) {
      await this.#countBadEmailChange(found?.user?.email ?? null, context)
      throw new AuthvoraError('INVALID_EMAIL_CHANGE_TOKEN', 'Email change link is invalid or expired.')
    }
    const pendingUser = found.user
    if (!accountActive(pendingUser)) {
      await this.#countBadEmailChange(pendingUser.email, context)
      throw new AuthvoraError('ACCOUNT_DISABLED', ACCOUNT_DISABLED_MESSAGE)
    }
    const events: AuthvoraEvent[] = []
    try {
      await this.repo.transaction(async () => {
        const owner = await this.repo.findUserByEmail(found.newEmail)
        if (owner && owner.id !== pendingUser.id) throw new AuthvoraError('EMAIL_IN_USE', 'An account with that email already exists.')
        const consumed = await this.repo.consumeEmailChange(pendingUser.id, tokenHash, iso)
        if (!consumed) throw new AuthvoraError('INVALID_EMAIL_CHANGE_TOKEN', 'Email change link is invalid or expired.')
        const applied = await this.repo.applyEmailChange(pendingUser.id, found.newEmail, iso)
        if (!applied) throw new AuthvoraError('ACCOUNT_DISABLED', ACCOUNT_DISABLED_MESSAGE)
        const changed = this.#event('email.changed', pendingUser.id, iso, { email: found.newEmail })
        await this.repo.audit(changed)
        events.push(changed)
        const revoked = await this.repo.revokeAllForUser(pendingUser.id, iso)
        if (revoked > 0) {
          const cleared = this.#event('session.revoked', pendingUser.id, iso, { reason: 'email_changed' })
          await this.repo.audit(cleared)
          events.push(cleared)
        }
      })
    } catch (error) {
      rethrow(error)
    }
    await this.#flush(events)
    return { ok: true }
  }

  async lockoutStatus(userId: string) {
    this.#requireFeature('email-verification')
    if (typeof userId !== 'string' || userId.trim() === '') throw new AuthvoraError('INVALID_INPUT', 'User id is required.')
    const user = await this.repo.findUserById(userId)
    if (!user) throw new AuthvoraError('INVALID_INPUT', 'User not found.')
    return emailVerificationStatus(user, this.config.emailVerification, this.config.now())
  }

  async requestPasswordReset(email: unknown, context: RequestContext = {}): Promise<{ message: string }> {
    this.#requireFeature('password-reset')
    const normalized = normalizeEmail(email)
    const decision = await this.abuse.record('password_reset', normalized, context.ip)
    if (!normalized || decision.locked) return { message: RESET_MESSAGE }
    const user = await this.repo.findUserByEmail(normalized)
    if (!user || user.deletedAt || user.blacklisted) return { message: RESET_MESSAGE }
    const passwordHash = await this.repo.activePasswordHash(user.id)
    if (!passwordHash) return { message: RESET_MESSAGE }
    const now = this.config.now()
    const iso = now.toISOString()
    const token = randomToken()
    const expiresAt = new Date(now.getTime() + this.config.passwordReset.ttlSeconds * 1000).toISOString()
    const events: AuthvoraEvent[] = []
    try {
      await this.repo.transaction(async () => {
        await this.repo.setPasswordReset(user.id, hashToken(token), expiresAt, iso)
        const event = this.#event('password.reset_requested', user.id, iso)
        await this.repo.audit(event)
        events.push(event)
        await deliverMail(this.config, this.#mail(user, 'password_reset', { token, expiresAt }))
      })
    } catch (error) {
      if (isAuthvoraError(error) && error.code === 'EMAIL_SEND_FAILED') return { message: RESET_MESSAGE }
      rethrow(error)
    }
    await this.#flush(events)
    return { message: RESET_MESSAGE }
  }

  async resetPassword(input: PasswordResetInput): Promise<{ ok: true }> {
    this.#requireFeature('password-reset')
    const raw = cleanOpaqueToken(input?.token)
    if (!raw) throw new AuthvoraError('INVALID_RESET_TOKEN', 'Password reset link is invalid or expired.')
    if (typeof input.password !== 'string') throw new AuthvoraError('INVALID_INPUT', 'Password is required.')
    const now = this.config.now()
    const iso = now.toISOString()
    const tokenHash = hashToken(raw)
    const found = usableReset(await this.repo.findPasswordReset(tokenHash), tokenHash, iso)
    if (!found) throw new AuthvoraError('INVALID_RESET_TOKEN', 'Password reset link is invalid or expired.')
    const passwordOptions = passwordHashOptions(this.config)
    const policy = evaluatePassword(input.password, this.config.passwordPolicy, maxPasswordBytes(passwordOptions.algorithm))
    if (!policy.valid) {
      throw new AuthvoraError('PASSWORD_TOO_WEAK', 'Password does not meet the policy.', { missing: policy.missing })
    }
    const nextHash = await hashPassword(input.password, passwordOptions)
    const events: AuthvoraEvent[] = []
    try {
      await this.repo.transaction(async () => {
        const consumed = await this.repo.consumePasswordReset(found.user.id, tokenHash, iso)
        if (!consumed) throw new AuthvoraError('INVALID_RESET_TOKEN', 'Password reset link is invalid or expired.')
        await this.repo.insertActivePassword(found.user.id, randomUUID(), nextHash, iso, this.config.passwordHistoryLimit)
        const changed = this.#event('password.changed', found.user.id, iso)
        await this.repo.audit(changed)
        events.push(changed)
        const revoked = await this.repo.revokeAllForUser(found.user.id, iso)
        if (revoked > 0) {
          const cleared = this.#event('session.revoked', found.user.id, iso, { reason: 'password_reset' })
          await this.repo.audit(cleared)
          events.push(cleared)
        }
      })
    } catch (error) {
      rethrow(error)
    }
    await this.#flush(events)
    return { ok: true }
  }

  async listForUser(userId: string): Promise<SessionSummary[]> {
    if (typeof userId !== 'string' || userId.trim() === '') return []
    return this.repo.listForUser(userId)
  }

  async revoke(sessionId: string, context: RequestContext = {}): Promise<{ revoked: boolean }> {
    if (typeof sessionId !== 'string' || sessionId.trim() === '') return { revoked: false }
    const events: AuthvoraEvent[] = []
    let revoked = false
    try {
      await this.repo.transaction(async () => {
        const session = await this.repo.findSession(sessionId)
        if (!session || session.disabled) return
        revoked = await this.repo.revokeSession(session.id, this.config.now().toISOString())
        if (!revoked) return
        const event = this.#event('session.revoked', session.userId, this.config.now().toISOString(), {
          sessionId: session.id,
          reason: 'revoke',
        })
        await this.repo.audit(event, context)
        events.push(event)
      })
    } catch (error) {
      rethrow(error)
    }
    await this.#flush(events)
    return { revoked }
  }

  async revokeForUser(userId: string, sessionId: string, context: RequestContext = {}): Promise<{ revoked: boolean }> {
    const id = typeof sessionId === 'string' ? sessionId.trim() : ''
    if (!/^[A-Za-z0-9_-]{1,128}$/.test(id)) throw new AuthvoraError('NOT_FOUND', 'Session not found.')
    const session = await this.repo.findSession(id)
    if (!session || session.userId !== userId) throw new AuthvoraError('NOT_FOUND', 'Session not found.')
    if (session.disabled) return { revoked: false }
    return this.revoke(session.id, context)
  }

  async revokeAllForUser(userId: string, options?: { exceptSessionId?: string }, context: RequestContext = {}): Promise<{ revoked: number }> {
    if (typeof userId !== 'string' || userId.trim() === '') return { revoked: 0 }
    const except = options?.exceptSessionId?.trim() || null
    const events: AuthvoraEvent[] = []
    let revoked = 0
    try {
      await this.repo.transaction(async () => {
        const iso = this.config.now().toISOString()
        revoked = await this.repo.revokeAllForUser(userId, iso, except)
        if (revoked === 0) return
        const event = this.#event('session.revoked', userId, iso, { reason: except ? 'revoke_others' : 'revoke_all' })
        await this.repo.audit(event, context)
        events.push(event)
      })
    } catch (error) {
      rethrow(error)
    }
    await this.#flush(events)
    return { revoked }
  }

  async #rotate(
    claims: TokenClaims,
    refreshToken: string,
    secret: JwtSigner,
    context: RequestContext,
    events: AuthvoraEvent[],
  ): Promise<RefreshOutcome> {
    const session = await this.repo.findSession(claims.sid)
    if (!session || session.userId !== claims.sub) return { kind: 'revoked' }
    const now = this.config.now()
    const iso = now.toISOString()
    if (session.disabled) return { kind: 'revoked' }
    if (session.expiresAt <= iso) return { kind: 'expired' }
    const presented = hashToken(refreshToken)
    if (!hashesEqual(session.refreshTokenHash, presented)) {
      await this.#revokeForReuse(session.id, session.userId, iso, context, events)
      return { kind: 'revoked' }
    }
    const user = await this.repo.findUserById(session.userId)
    if (!user || !accountActive(user)) return { kind: 'disabled' }
    const placement = await this.#placement(user, session.activeTenantId)
    const next = this.#pair(user.id, session.id, secret, now, claims.amr, placement.tenantId)
    const rotated = await this.repo.rotateRefresh(session.id, session.refreshTokenHash, hashToken(next.refreshToken), next.refreshExpiresAt, iso)
    if (!rotated) {
      await this.#revokeForReuse(session.id, session.userId, iso, context, events)
      return { kind: 'revoked' }
    }
    if (placement.tenantId !== session.activeTenantId) await this.repo.setActiveTenant(session.id, placement.tenantId)
    await this.repo.insertAccess(randomUUID(), session.id, hashToken(next.accessToken), next.accessExpiresAt, iso)
    const event = this.#event('session.refreshed', user.id, iso, { sessionId: session.id })
    await this.repo.audit(event, context)
    events.push(event)
    return {
      kind: 'ok',
      session: {
        accessToken: next.accessToken,
        refreshToken: next.refreshToken,
        sessionId: session.id,
        user,
        tenantId: placement.tenantId,
        role: placement.role,
      },
    }
  }

  async #revokeForReuse(sessionId: string, userId: string, iso: string, context: RequestContext, events: AuthvoraEvent[]): Promise<void> {
    const revoked = await this.repo.revokeSession(sessionId, iso)
    if (!revoked) return
    const event = this.#event('session.revoked', userId, iso, { sessionId, reason: 'refresh_reuse' })
    await this.repo.audit(event, context)
    events.push(event)
  }

  async #issueOrChallenge(
    user: AuthvoraUser,
    context: RequestContext,
    amr: string[],
    secret: JwtSigner,
    events: AuthvoraEvent[],
    tenantHint: string | null = null,
  ): Promise<{ session?: SessionResult; challenge?: MfaChallenge }> {
    const challenge = await beginMfaChallenge(this.totpSecrets, this.mfaTokens, this.config, user.id, amr)
    if (!challenge) return { session: await this.#mint(user, context, amr, secret, events, tenantHint) }
    const iso = this.config.now().toISOString()
    const event = this.#event('mfa.challenged', user.id, iso, { reason: challenge.enrollmentRequired ? 'enroll' : 'verify' })
    await this.repo.audit(event, context)
    events.push(event)
    return { challenge }
  }

  async #complete(
    events: AuthvoraEvent[],
    session: SessionResult | undefined,
    challenge: MfaChallenge | undefined,
    created?: AuthvoraUser,
    effects: TenantEffect[] = [],
  ): Promise<IssuedSession> {
    if (challenge) {
      await this.#flush(events)
      await this.#notifyCreated(created, effects)
      throw new AuthvoraError('MFA_REQUIRED', 'A second factor is required.', {
        mfaToken: challenge.token,
        totpRequired: true,
        enrollmentRequired: challenge.enrollmentRequired,
      })
    }
    if (!session) throw new AuthvoraError('DATABASE_UNREACHABLE', 'Database connection failed.')
    return this.#finish(events, session, created, effects)
  }

  async #mint(
    user: AuthvoraUser,
    context: RequestContext,
    amr: string[],
    secret: JwtSigner,
    events: AuthvoraEvent[],
    tenantHint: string | null = null,
  ): Promise<SessionResult> {
    const now = this.config.now()
    const iso = now.toISOString()
    const sessionId = randomUUID()
    const placement = await this.#placement(user, tenantHint)
    const pair = this.#pair(user.id, sessionId, secret, now, amr, placement.tenantId)
    await this.repo.insertSession({
      id: sessionId,
      userId: user.id,
      refreshTokenHash: hashToken(pair.refreshToken),
      activeTenantId: placement.tenantId,
      expiresAt: pair.refreshExpiresAt,
      createdAt: iso,
      context,
    })
    await this.repo.insertAccess(randomUUID(), sessionId, hashToken(pair.accessToken), pair.accessExpiresAt, iso)
    const event = this.#event('session.created', user.id, iso, { sessionId })
    await this.repo.audit(event, context)
    events.push(event)
    return {
      accessToken: pair.accessToken,
      refreshToken: pair.refreshToken,
      sessionId,
      user,
      tenantId: placement.tenantId,
      role: placement.role,
    }
  }

  #pair(userId: string, sessionId: string, secret: JwtSigner, now: Date, amr: string[] | undefined, tenantId: string | null = null): {
    accessToken: string
    refreshToken: string
    accessExpiresAt: string
    refreshExpiresAt: string
  } {
    const issuedAt = Math.floor(now.getTime() / 1000)
    const methods = cleanAmr(amr)
    const accessClaims: TokenClaims = {
      sub: userId,
      sid: sessionId,
      use: 'access',
      iat: issuedAt,
      exp: issuedAt + this.config.accessTtlSeconds,
      jti: randomUUID(),
    }
    const refreshClaims: TokenClaims = {
      sub: userId,
      sid: sessionId,
      use: 'refresh',
      iat: issuedAt,
      exp: issuedAt + this.config.refreshTtlSeconds,
      jti: randomUUID(),
    }
    if (methods.length > 0) {
      accessClaims.amr = methods
      refreshClaims.amr = methods
    }
    if (tenantId) {
      accessClaims.tid = tenantId
      refreshClaims.tid = tenantId
    }
    return {
      accessToken: signToken(accessClaims, secret),
      refreshToken: signToken(refreshClaims, secret),
      accessExpiresAt: new Date(now.getTime() + this.config.accessTtlSeconds * 1000).toISOString(),
      refreshExpiresAt: new Date(now.getTime() + this.config.refreshTtlSeconds * 1000).toISOString(),
    }
  }

  async #finish(events: AuthvoraEvent[], session: SessionResult, created?: AuthvoraUser, effects: TenantEffect[] = []): Promise<IssuedSession> {
    await this.#flush(events)
    await this.#notifyCreated(created, effects)
    return this.#enrich(session)
  }

  async #notifyCreated(created: AuthvoraUser | undefined, effects: TenantEffect[]): Promise<void> {
    try {
      if (created && this.config.hooks.onUserCreated) await this.config.hooks.onUserCreated(created)
    } finally {
      await this.runTenantEffects(effects)
    }
  }

  async provisionPersonalTenant(user: AuthvoraUser, context: RequestContext = {}, effects: TenantEffect[] = []): Promise<AuthvoraEvent[]> {
    return provisionPersonalTenant(
      this.tenancy,
      this.config,
      user,
      context,
      (event, ctx) => this.repo.audit(event, ctx),
      effects,
    )
  }

  async runTenantEffects(effects: TenantEffect[]): Promise<void> {
    for (const effect of effects) await effect(this.config.hooks)
  }

  async #placement(user: AuthvoraUser, hint: string | null) {
    return resolveSessionTenant(this.tenancy, this.config, user, hint)
  }

  async #verifiedTenant(userId: string, preferred: string | null, requested: string | null | undefined) {
    if (!this.config.features.includes('tenancy')) return { tenantId: null, role: null }
    const explicit = requestedTenant(requested)
    if (explicit) {
      const access = await lookupTenantAccess(this.tenancy, userId, explicit)
      if (access.kind === 'missing') throw new AuthvoraError('TENANT_NOT_FOUND', 'Tenant not found.')
      if (access.kind === 'denied') throw new AuthvoraError('TENANT_FORBIDDEN', 'You do not have access to this tenant.')
      return { tenantId: explicit, role: access.role }
    }
    return readActiveTenant(this.tenancy, userId, preferred)
  }

  async #enrich(session: SessionResult): Promise<IssuedSession> {
    const issued: IssuedSession = { ...session }
    if (this.config.hooks.enrichSession) {
      const extra = await this.config.hooks.enrichSession(session)
      if (extra && typeof extra === 'object') {
        for (const [key, value] of Object.entries(extra)) {
          if (PROTECTED_SESSION_KEYS.has(key)) continue
          issued[key] = value
        }
      }
    }
    if (this.config.hooks.onSessionIssued) await this.config.hooks.onSessionIssued(issued)
    return issued
  }

  async #flush(events: AuthvoraEvent[]): Promise<void> {
    if (!this.config.hooks.onEvent) return
    for (const event of events) await this.config.hooks.onEvent(event)
  }

  #event(event: AuthvoraEventName, userId: string, timestamp: string, extra: Partial<AuthvoraEvent> = {}): AuthvoraEvent {
    return {
      schemaVersion: 1,
      eventId: randomUUID(),
      event,
      timestamp,
      userId,
      ...extra,
    }
  }

  #canRefreshUnverified(user: AuthvoraUser): boolean {
    return this.#feature('email-verification') && !this.config.skipEmailVerification && user.emailVerifiedAt === null && accountActive(user)
  }

  #verificationForSignup(user: AuthvoraUser, now: Date, iso: string): {
    emailVerifiedAt: string | null
    tokenHash: string | null
    expiresAt: string | null
    sentAt: string | null
    mail?: AuthvoraMail
  } {
    if (!this.#feature('email-verification')) {
      return { emailVerifiedAt: null, tokenHash: null, expiresAt: null, sentAt: null }
    }
    if (this.config.skipEmailVerification) {
      return { emailVerifiedAt: iso, tokenHash: null, expiresAt: null, sentAt: null }
    }
    const token = randomToken()
    const expiresAt = new Date(now.getTime() + this.config.emailVerification.tokenTtlHours * 3_600_000).toISOString()
    return {
      emailVerifiedAt: null,
      tokenHash: hashToken(token),
      expiresAt,
      sentAt: iso,
      mail: this.#mail(user, 'email_verification', { token, expiresAt }),
    }
  }

  #mail(user: AuthvoraUser, type: AuthvoraMailType, extra?: { token: string; expiresAt: string }): AuthvoraMail {
    return this.#addressMail(user, user.email, type, extra)
  }

  #addressMail(
    user: AuthvoraUser,
    to: string,
    type: AuthvoraMailType,
    extra?: { token?: string; expiresAt?: string; newEmail?: string },
  ): AuthvoraMail {
    const data: AuthvoraMail['data'] = { firstName: user.firstName, lastName: user.lastName }
    if (extra?.token) data.token = extra.token
    if (extra?.expiresAt) data.expiresAt = extra.expiresAt
    if (extra?.newEmail) data.newEmail = extra.newEmail
    return { type, to, locale: user.preferredLanguage, data }
  }

  #feature(id: FeatureId): boolean {
    return this.config.features.includes(id)
  }

  #requireFeature(id: FeatureId): void {
    if (!this.#feature(id)) throw new AuthvoraError('FEATURE_DISABLED', `Feature ${id} is not enabled.`)
  }

  async #countBadEmailChange(email: string | null, context: RequestContext): Promise<void> {
    const decision = await this.abuse.record('email_change', email, context.ip)
    if (decision.locked) throw rateLimited(decision)
  }

  #assertPasswordMethod(): void {
    if (!this.config.loginMethods.includes('password')) {
      throw new AuthvoraError('LOGIN_METHOD_DISABLED', 'Password login is not enabled.')
    }
  }

  #secret(): JwtSigner {
    return requireJwtSigner(this.config)
  }

}

function accountActive(user: AuthvoraUser): boolean {
  return !user.disabled && !user.blacklisted && user.deletedAt === null
}

function randomToken(): string {
  return randomBytes(32).toString('base64url')
}

function cleanOpaqueToken(value: unknown): string | null {
  if (typeof value !== 'string') return null
  const token = value.trim()
  if (token.length < 20 || token.length > 512) return null
  if (!/^[A-Za-z0-9_-]+$/.test(token)) return null
  return token
}

function cooldownRemaining(sentAt: string | null, now: Date, cooldownSeconds: number): number {
  if (!sentAt) return 0
  const sent = Date.parse(sentAt)
  if (!Number.isFinite(sent)) return 0
  const elapsed = (now.getTime() - sent) / 1000
  if (elapsed >= cooldownSeconds) return 0
  return Math.max(1, Math.ceil(cooldownSeconds - elapsed))
}

function usableReset(found: PasswordResetRecord | undefined, tokenHash: string, iso: string): PasswordResetRecord | undefined {
  if (!found || !found.expiresAt || found.expiresAt <= iso) return undefined
  if (!hashesEqual(found.tokenHash, tokenHash)) return undefined
  if (found.user.deletedAt || found.user.blacklisted) return undefined
  return found
}

function hasInviteField(value: unknown): boolean {
  return value !== undefined && value !== null && value !== ''
}

function readInviteField(value: unknown): string | null {
  if (!hasInviteField(value)) return null
  const token = cleanInviteToken(value)
  if (!token) throw new AuthvoraError('INVITE_INVALID', 'Invite is invalid.')
  return token
}

function requestedTenant(value: string | null | undefined): string | null {
  if (value === undefined || value === null || value === '') return null
  const id = cleanTenantId(value)
  if (!id) throw new AuthvoraError('INVALID_INPUT', 'Tenant id is invalid.')
  return id
}

function normalizeEmail(value: unknown): string | null {
  if (typeof value !== 'string') return null
  const email = value.trim().toLowerCase()
  if (email.length < 3 || email.length > 320) return null
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return null
  return email
}

function profileFields(input: SignupInput): { firstName: string | null; lastName: string | null; preferredLanguage: string | null } {
  return {
    firstName: optionalName(input?.firstName, 'firstName'),
    lastName: optionalName(input?.lastName, 'lastName'),
    preferredLanguage: optionalLanguage(input?.preferredLanguage),
  }
}

function optionalName(value: unknown, field: string): string | null {
  if (value === undefined || value === null) return null
  if (typeof value !== 'string') throw new AuthvoraError('INVALID_INPUT', `${field} must be a string or null.`)
  const trimmed = value.trim()
  if (trimmed.length > 200) throw new AuthvoraError('INVALID_INPUT', `${field} is too long.`)
  return trimmed || null
}

function optionalLanguage(value: unknown): string | null {
  if (value === undefined || value === null || value === '') return null
  if (typeof value !== 'string' || !/^[A-Za-z]{2,8}(-[A-Za-z0-9]{1,8})*$/.test(value)) {
    throw new AuthvoraError('INVALID_INPUT', 'preferredLanguage must be a language tag.')
  }
  return value
}

function passwordHashOptions(config: ResolvedConfig): PasswordHashOptions {
  return {
    algorithm: config.passwordHash,
    bcryptCost: config.bcryptCost,
    argon2: config.argon2,
  }
}

function parseProfilePatch(input: UpdateProfileInput, emailChangeEnabled: boolean): {
  fields: string[]
  values: { firstName?: string | null; lastName?: string | null; preferredLanguage?: string | null }
} {
  if (!input || typeof input !== 'object' || Array.isArray(input)) throw new AuthvoraError('INVALID_INPUT', 'Profile patch is required.')
  const record = input as unknown as Record<string, unknown>
  if ('email' in record) {
    if (emailChangeEnabled) {
      throw new AuthvoraError('INVALID_INPUT', 'Change email with POST /v1/email/change and POST /v1/email/change/confirm.')
    }
    throw new AuthvoraError('FEATURE_DISABLED', 'email-change is not enabled.')
  }
  if ('password' in record) {
    throw new AuthvoraError('INVALID_INPUT', 'Password cannot be changed with updateProfile.')
  }
  const values: { firstName?: string | null; lastName?: string | null; preferredLanguage?: string | null } = {}
  const fields: string[] = []
  if ('firstName' in record) {
    values.firstName = optionalName(record.firstName, 'firstName')
    fields.push('firstName')
  }
  if ('lastName' in record) {
    values.lastName = optionalName(record.lastName, 'lastName')
    fields.push('lastName')
  }
  if ('preferredLanguage' in record) {
    values.preferredLanguage = optionalLanguage(record.preferredLanguage)
    fields.push('preferredLanguage')
  }
  return { fields, values }
}

function cleanAmr(amr: string[] | undefined): string[] {
  if (!amr) return []
  const out: string[] = []
  for (const item of amr) {
    if (typeof item === 'string' && /^[a-z0-9_]{1,32}$/.test(item) && !out.includes(item)) out.push(item)
  }
  return out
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
