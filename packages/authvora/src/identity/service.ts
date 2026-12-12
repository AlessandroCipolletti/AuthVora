import { randomUUID } from 'node:crypto'
import { jwtSecretProblem, type ResolvedConfig } from '../config.js'
import { AuthvoraError, isAuthvoraError, sanitizeDbError } from '../errors.js'
import { hashToken, hashesEqual, readToken, signToken, type TokenClaims } from './jwt.js'
import { evaluatePassword, hashPassword, passwordTooLong, passwordsMatch } from './password.js'
import { IdentityRepository } from './repository.js'
import type { AuthvoraStore } from '../storage/store.js'
import type {
  AuthvoraEvent,
  AuthvoraEventName,
  AuthvoraUser,
  ChangePasswordInput,
  CreateSessionInput,
  IssuedSession,
  LoginInput,
  RequestContext,
  SessionResult,
  SessionSummary,
  SignupInput,
  UpdateProfileInput,
  VerifiedAccess,
} from './types.js'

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

  constructor(
    store: AuthvoraStore,
    private readonly config: ResolvedConfig,
  ) {
    this.repo = new IdentityRepository(store)
  }

  async signup(input: SignupInput, context: RequestContext = {}): Promise<IssuedSession> {
    const secret = this.#secret()
    this.#assertPasswordMethod()
    if (this.config.signupMode === 'inviteOnly') {
      throw new AuthvoraError('SIGNUP_INVITE_ONLY', 'Signup requires an invite.')
    }
    const email = normalizeEmail(input?.email)
    if (!email) throw new AuthvoraError('INVALID_INPUT', 'Email is invalid.')
    const password = typeof input?.password === 'string' ? input.password : ''
    if (typeof input?.password !== 'string') throw new AuthvoraError('INVALID_INPUT', 'Password is required.')
    const policy = evaluatePassword(password, this.config.passwordPolicy)
    if (!policy.valid) {
      throw new AuthvoraError('PASSWORD_TOO_WEAK', 'Password does not meet the policy.', { missing: policy.missing })
    }
    const accepted = input.acceptedTermsAndPrivacy === true
    if (this.config.requireAcceptedTerms && !accepted) {
      throw new AuthvoraError('LEGAL_ACCEPTANCE_REQUIRED', 'Terms and privacy acceptance is required.')
    }
    const profile = profileFields(input)
    const now = this.config.now()
    const iso = now.toISOString()
    const user: AuthvoraUser = {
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
    const passwordHash = await hashPassword(password, this.config.bcryptCost)
    const events: AuthvoraEvent[] = []
    let session: SessionResult | undefined
    try {
      await this.repo.transaction(async () => {
        const existing = await this.repo.findUserByEmail(email)
        if (existing) throw new AuthvoraError('EMAIL_IN_USE', 'An account with that email already exists.')
        await this.repo.insertUser({
          id: user.id,
          email: user.email,
          firstName: user.firstName,
          lastName: user.lastName,
          preferredLanguage: user.preferredLanguage,
          termsAcceptedAt: user.termsAcceptedAt,
          createdAt: iso,
        })
        await this.repo.insertActivePassword(user.id, randomUUID(), passwordHash, iso, this.config.passwordHistoryLimit)
        const created = this.#event('user.created', user.id, iso, { email: user.email })
        await this.repo.audit(created, context)
        events.push(created)
        session = await this.#mint(user, context, ['password'], secret, events)
      })
    } catch (error) {
      rethrow(error)
    }
    if (!session) throw new AuthvoraError('DATABASE_UNREACHABLE', 'Database connection failed.')
    return this.#finish(events, session, user)
  }

  async login(input: LoginInput, context: RequestContext = {}): Promise<IssuedSession> {
    const secret = this.#secret()
    this.#assertPasswordMethod()
    const email = normalizeEmail(input?.email)
    const password = typeof input?.password === 'string' ? input.password : ''
    if (!email || typeof input?.password !== 'string' || password.length === 0 || passwordTooLong(password)) {
      await passwordsMatch(password, undefined, this.config.bcryptCost)
      throw new AuthvoraError('INVALID_CREDENTIALS', INVALID_CREDENTIALS_MESSAGE)
    }
    const user = await this.repo.findUserByEmail(email)
    const passwordHash = user ? await this.repo.activePasswordHash(user.id) : undefined
    const matches = await passwordsMatch(password, passwordHash, this.config.bcryptCost)
    if (!user || !passwordHash || !matches) throw new AuthvoraError('INVALID_CREDENTIALS', INVALID_CREDENTIALS_MESSAGE)
    if (!accountActive(user)) throw new AuthvoraError('ACCOUNT_DISABLED', ACCOUNT_DISABLED_MESSAGE)
    const events: AuthvoraEvent[] = []
    let session: SessionResult | undefined
    try {
      await this.repo.transaction(async () => {
        session = await this.#mint(user, context, ['password'], secret, events)
      })
    } catch (error) {
      rethrow(error)
    }
    if (!session) throw new AuthvoraError('DATABASE_UNREACHABLE', 'Database connection failed.')
    return this.#finish(events, session)
  }

  async updateProfile(userId: string, input: UpdateProfileInput): Promise<AuthvoraUser> {
    if (typeof userId !== 'string' || userId.trim() === '') throw new AuthvoraError('INVALID_INPUT', 'User id is required.')
    const patch = parseProfilePatch(input)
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
    const policy = evaluatePassword(input.newPassword, this.config.passwordPolicy)
    if (!policy.valid) {
      throw new AuthvoraError('PASSWORD_TOO_WEAK', 'Password does not meet the policy.', { missing: policy.missing })
    }
    const user = await this.repo.findUserById(input.userId)
    const passwordHash = user ? await this.repo.activePasswordHash(user.id) : undefined
    const matches = await passwordsMatch(input.currentPassword, passwordHash, this.config.bcryptCost)
    if (!user || !passwordHash || !matches) throw new AuthvoraError('INVALID_CREDENTIALS', 'Current password is incorrect.')
    if (!accountActive(user)) throw new AuthvoraError('ACCOUNT_DISABLED', ACCOUNT_DISABLED_MESSAGE)
    const nextHash = await hashPassword(input.newPassword, this.config.bcryptCost)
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

  async verifyAccess(accessToken: string): Promise<VerifiedAccess> {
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
    return { user, sessionId: session.id, tenantId: null, role: null }
  }

  async listForUser(userId: string): Promise<SessionSummary[]> {
    if (typeof userId !== 'string' || userId.trim() === '') return []
    return this.repo.listForUser(userId)
  }

  async revoke(sessionId: string): Promise<{ revoked: boolean }> {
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
        await this.repo.audit(event)
        events.push(event)
      })
    } catch (error) {
      rethrow(error)
    }
    await this.#flush(events)
    return { revoked }
  }

  async revokeAllForUser(userId: string): Promise<{ revoked: number }> {
    if (typeof userId !== 'string' || userId.trim() === '') return { revoked: 0 }
    const events: AuthvoraEvent[] = []
    let revoked = 0
    try {
      await this.repo.transaction(async () => {
        const iso = this.config.now().toISOString()
        revoked = await this.repo.revokeAllForUser(userId, iso)
        if (revoked === 0) return
        const event = this.#event('session.revoked', userId, iso, { reason: 'revoke_all' })
        await this.repo.audit(event)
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
    secret: string,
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
    const next = this.#pair(user.id, session.id, secret, now, claims.amr)
    const rotated = await this.repo.rotateRefresh(session.id, session.refreshTokenHash, hashToken(next.refreshToken), next.refreshExpiresAt, iso)
    if (!rotated) {
      await this.#revokeForReuse(session.id, session.userId, iso, context, events)
      return { kind: 'revoked' }
    }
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
        tenantId: null,
        role: null,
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

  async #mint(user: AuthvoraUser, context: RequestContext, amr: string[], secret: string, events: AuthvoraEvent[]): Promise<SessionResult> {
    const now = this.config.now()
    const iso = now.toISOString()
    const sessionId = randomUUID()
    const pair = this.#pair(user.id, sessionId, secret, now, amr)
    await this.repo.insertSession({
      id: sessionId,
      userId: user.id,
      refreshTokenHash: hashToken(pair.refreshToken),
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
      tenantId: null,
      role: null,
    }
  }

  #pair(userId: string, sessionId: string, secret: string, now: Date, amr: string[] | undefined): {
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
    return {
      accessToken: signToken(accessClaims, secret),
      refreshToken: signToken(refreshClaims, secret),
      accessExpiresAt: new Date(now.getTime() + this.config.accessTtlSeconds * 1000).toISOString(),
      refreshExpiresAt: new Date(now.getTime() + this.config.refreshTtlSeconds * 1000).toISOString(),
    }
  }

  async #finish(events: AuthvoraEvent[], session: SessionResult, created?: AuthvoraUser): Promise<IssuedSession> {
    await this.#flush(events)
    if (created && this.config.hooks.onUserCreated) await this.config.hooks.onUserCreated(created)
    return this.#enrich(session)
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

  #assertPasswordMethod(): void {
    if (!this.config.loginMethods.includes('password')) {
      throw new AuthvoraError('LOGIN_METHOD_DISABLED', 'Password login is not enabled.')
    }
  }

  #secret(): string {
    const secret = this.config.jwtSecret
    const problem = jwtSecretProblem(secret)
    if (problem && (this.config.mode !== 'test' || problem === 'missing')) {
      throw new AuthvoraError(
        problem === 'weak' ? 'JWT_SECRET_WEAK' : 'JWT_SECRET_MISSING',
        problem === 'weak' ? 'AUTHVORA_JWT_SECRET is too short or too easy to guess.' : 'AUTHVORA_JWT_SECRET is required.',
      )
    }
    if (!secret) throw new AuthvoraError('JWT_SECRET_MISSING', 'AUTHVORA_JWT_SECRET is required.')
    return secret
  }

}

function accountActive(user: AuthvoraUser): boolean {
  return !user.disabled && !user.blacklisted && user.deletedAt === null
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

function parseProfilePatch(input: UpdateProfileInput): {
  fields: string[]
  values: { firstName?: string | null; lastName?: string | null; preferredLanguage?: string | null }
} {
  if (!input || typeof input !== 'object' || Array.isArray(input)) throw new AuthvoraError('INVALID_INPUT', 'Profile patch is required.')
  const record = input as unknown as Record<string, unknown>
  if ('email' in record || 'password' in record) {
    throw new AuthvoraError('INVALID_INPUT', 'Email and password cannot be changed with updateProfile.')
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
