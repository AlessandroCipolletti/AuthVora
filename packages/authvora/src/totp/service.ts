import { randomBytes, randomUUID } from 'node:crypto'
import { AuthAttemptGuard, rateLimited } from '../abuse/guard.js'
import type { ResolvedConfig } from '../config.js'
import { AuthvoraError, isAuthvoraError, sanitizeDbError } from '../errors.js'
import { hashToken, hashesEqual } from '../identity/jwt.js'
import { passwordsMatch, type PasswordHashOptions } from '../identity/password.js'
import { IdentityRepository } from '../identity/repository.js'
import type { IdentityService } from '../identity/service.js'
import type { AuthvoraEvent, AuthvoraUser, IssuedSession, RequestContext } from '../identity/types.js'
import type { AuthvoraStore } from '../storage/store.js'
import {
  RECOVERY_CODE_COUNT,
  base32Encode,
  decryptSecret,
  encryptSecret,
  generateRecoveryCode,
  normalizeRecoveryCode,
  otpauthUri,
  requirePepper,
  totpMatches,
} from './crypto.js'
import { MfaRepository, TotpRepository, type MfaTokenRecord } from './repository.js'

const MAX_ATTEMPTS = 5
const INVALID = 'Authenticator code is invalid.'

export interface TotpEnrollStart {
  secret: string
  otpauthUri: string
}

export interface TotpEnrollResult {
  recoveryCodes: string[]
  session?: IssuedSession
}

export class TotpService {
  private readonly secrets: TotpRepository
  private readonly tokens: MfaRepository
  private readonly users: IdentityRepository
  private readonly abuse: AuthAttemptGuard

  constructor(
    store: AuthvoraStore,
    private readonly config: ResolvedConfig,
    private readonly identity: IdentityService,
  ) {
    this.secrets = new TotpRepository(store)
    this.tokens = new MfaRepository(store)
    this.users = new IdentityRepository(store)
    this.abuse = new AuthAttemptGuard(store, config)
  }

  async enrollBegin(input: { accessToken?: string; mfaToken?: string }): Promise<TotpEnrollStart> {
    this.#assertAvailable()
    const actor = await this.#actor(input, 'enroll')
    const active = await this.secrets.findByStatus(actor.user.id, 'active')
    if (active) throw new AuthvoraError('INVALID_INPUT', 'TOTP is already enabled.')
    const pepper = requirePepper(this.config)
    const raw = randomBytes(20)
    const secret = base32Encode(raw)
    const iso = this.config.now().toISOString()
    try {
      await this.secrets.transaction(async () => {
        await this.secrets.deletePending(actor.user.id)
        await this.secrets.insertSecret(randomUUID(), actor.user.id, encryptSecret(raw, pepper), 'pending', iso)
      })
    } catch (error) {
      rethrow(error)
    }
    return { secret, otpauthUri: otpauthUri(actor.user.email, secret) }
  }

  async enrollConfirm(
    input: { accessToken?: string; mfaToken?: string; code?: string },
    context: RequestContext = {},
  ): Promise<TotpEnrollResult> {
    this.#assertAvailable()
    const code = typeof input.code === 'string' ? input.code.trim() : ''
    if (!/^\d{6}$/.test(code)) throw new AuthvoraError('TOTP_INVALID', INVALID)
    const actor = await this.#actor(input, 'enroll')
    const pepper = requirePepper(this.config)
    const pending = await this.secrets.findByStatus(actor.user.id, 'pending')
    if (!pending) throw new AuthvoraError('TOTP_INVALID', INVALID)
    let raw: Buffer
    try {
      raw = decryptSecret(pending.ciphertext, pepper)
    } catch {
      throw new AuthvoraError('TOTP_INVALID', INVALID)
    }
    if (!totpMatches(raw, code, this.config.now())) throw new AuthvoraError('TOTP_INVALID', INVALID)
    const iso = this.config.now().toISOString()
    const recoveryCodes = Array.from({ length: RECOVERY_CODE_COUNT }, () => generateRecoveryCode())
    const events: AuthvoraEvent[] = []
    try {
      await this.secrets.transaction(async () => {
        await this.secrets.activate(pending.id, actor.user.id, iso)
        await this.secrets.replaceRecoveryCodes(
          actor.user.id,
          recoveryCodes.map((recovery) => ({ id: randomUUID(), codeHash: hashToken(normalizeRecoveryCode(recovery) ?? recovery) })),
          iso,
        )
        if (actor.token) {
          const consumed = await this.tokens.consume(actor.token.id, iso)
          if (!consumed) throw new AuthvoraError('TOTP_INVALID', INVALID)
        }
        const enrolled = this.#event('totp.enrolled', actor.user.id, iso)
        await this.users.audit(enrolled, context)
        events.push(enrolled)
      })
    } catch (error) {
      rethrow(error)
    }
    await this.#flush(events)
    if (!actor.token) return { recoveryCodes }
    const session = await this.identity.createSession({
      userId: actor.user.id,
      amr: [...splitAmr(actor.token.amr), 'totp'],
      ip: context.ip,
      userAgent: context.userAgent,
      label: context.label,
    })
    return { recoveryCodes, session }
  }

  async verify(input: { mfaToken?: string; code?: string; recoveryCode?: string }, context: RequestContext = {}): Promise<IssuedSession> {
    this.#assertAvailable()
    const token = typeof input.mfaToken === 'string' ? input.mfaToken.trim() : ''
    if (!token) throw new AuthvoraError('TOTP_INVALID', INVALID)
    const presented = hashToken(token)
    const iso = this.config.now().toISOString()
    const found = await this.tokens.findOpen(presented, iso)
    if (!found || !hashesEqual(found.tokenHash, presented)) {
      hashesEqual(presented, hashToken('mfa-token'))
      const failed = await this.abuse.record('otp', null, context.ip)
      if (failed.locked) throw rateLimited(failed)
      throw new AuthvoraError('TOTP_INVALID', INVALID)
    }
    if (found.purpose !== 'verify') throw new AuthvoraError('TOTP_INVALID', INVALID)
    const code = typeof input.code === 'string' ? input.code.trim() : ''
    const recovery = typeof input.recoveryCode === 'string' ? input.recoveryCode : ''
    if (code && recovery) throw new AuthvoraError('INVALID_INPUT', 'Send one authenticator code or one recovery code.')
    const user = await this.users.findUserById(found.userId)
    if (!user || !accountActive(user)) throw new AuthvoraError('ACCOUNT_DISABLED', 'This account cannot sign in.')
    const blocked = await this.abuse.blocked('otp', user.email, context.ip)
    if (blocked.locked) {
      if (code) await this.#totpMatches(user.id, code)
      else hashesEqual(hashToken(recovery || 'recovery'), hashToken('recovery-code'))
      throw rateLimited(blocked)
    }
    const ok = code ? await this.#totpMatches(user.id, code) : recovery ? await this.#takeRecovery(user.id, recovery, iso) : false
    if (!ok) {
      const attempts = await this.tokens.incrementAttempts(found.id)
      if (attempts >= MAX_ATTEMPTS) await this.tokens.consume(found.id, iso)
      const failed = await this.abuse.record('otp', user.email, context.ip)
      if (failed.locked) throw rateLimited(failed)
      throw new AuthvoraError('TOTP_INVALID', INVALID)
    }
    const consumed = await this.tokens.consume(found.id, iso)
    if (!consumed) throw new AuthvoraError('TOTP_INVALID', INVALID)
    await this.abuse.clear('otp', user.email)
    const verified = this.#event('mfa.verified', user.id, iso)
    await this.users.audit(verified, context)
    await this.#flush([verified])
    return this.identity.createSession({
      userId: user.id,
      amr: [...splitAmr(found.amr), 'totp'],
      ip: context.ip,
      userAgent: context.userAgent,
      label: context.label,
    })
  }

  async disable(input: { accessToken?: string; password?: string; code?: string; recoveryCode?: string }, context: RequestContext = {}): Promise<{ ok: true }> {
    this.#assertAvailable()
    const verified = await this.identity.verifyAccess(input.accessToken ?? '')
    await this.#prove(verified.user, input)
    const iso = this.config.now().toISOString()
    const events: AuthvoraEvent[] = []
    try {
      await this.secrets.transaction(async () => {
        const active = await this.secrets.findByStatus(verified.user.id, 'active')
        if (!active) throw new AuthvoraError('INVALID_INPUT', 'TOTP is not enabled.')
        await this.secrets.deleteAllForUser(verified.user.id)
        const disabled = this.#event('totp.disabled', verified.user.id, iso)
        await this.users.audit(disabled, context)
        events.push(disabled)
      })
    } catch (error) {
      rethrow(error)
    }
    await this.#flush(events)
    await this.identity.revokeAllForUser(verified.user.id)
    return { ok: true }
  }

  async regenerate(input: { accessToken?: string; password?: string; code?: string; recoveryCode?: string }): Promise<{ recoveryCodes: string[] }> {
    this.#assertAvailable()
    const verified = await this.identity.verifyAccess(input.accessToken ?? '')
    await this.#prove(verified.user, input)
    const active = await this.secrets.findByStatus(verified.user.id, 'active')
    if (!active) throw new AuthvoraError('INVALID_INPUT', 'TOTP is not enabled.')
    const iso = this.config.now().toISOString()
    const recoveryCodes = Array.from({ length: RECOVERY_CODE_COUNT }, () => generateRecoveryCode())
    try {
      await this.secrets.replaceRecoveryCodes(
        verified.user.id,
        recoveryCodes.map((recovery) => ({ id: randomUUID(), codeHash: hashToken(normalizeRecoveryCode(recovery) ?? recovery) })),
        iso,
      )
    } catch (error) {
      rethrow(error)
    }
    return { recoveryCodes }
  }

  #assertAvailable(): void {
    if (!this.config.features.includes('totp') || this.config.totpPolicy === 'off') {
      throw new AuthvoraError('FEATURE_DISABLED', 'Feature totp is not enabled.')
    }
    if (!this.config.secondFactors.includes('totp')) {
      throw new AuthvoraError('LOGIN_METHOD_DISABLED', 'Second factor totp is not enabled.')
    }
  }

  async #actor(input: { accessToken?: string; mfaToken?: string }, purpose: 'enroll' | 'verify'): Promise<{ user: AuthvoraUser; token?: MfaTokenRecord }> {
    const access = input.accessToken?.trim() ?? ''
    const mfa = input.mfaToken?.trim() ?? ''
    if (access) {
      const verified = await this.identity.verifyAccess(access)
      return { user: verified.user }
    }
    if (!mfa) throw new AuthvoraError('SESSION_EXPIRED', 'Session expired.')
    const presented = hashToken(mfa)
    const token = await this.tokens.findOpen(presented, this.config.now().toISOString())
    if (!token || !hashesEqual(token.tokenHash, presented) || token.purpose !== purpose) {
      throw new AuthvoraError('TOTP_INVALID', INVALID)
    }
    const user = await this.users.findUserById(token.userId)
    if (!user || !accountActive(user)) throw new AuthvoraError('ACCOUNT_DISABLED', 'This account cannot sign in.')
    return { user, token }
  }

  async #prove(user: AuthvoraUser, input: { password?: string; code?: string; recoveryCode?: string }): Promise<void> {
    const password = typeof input.password === 'string' ? input.password : ''
    const code = typeof input.code === 'string' ? input.code.trim() : ''
    const recovery = typeof input.recoveryCode === 'string' ? input.recoveryCode : ''
    const provided = [password.length > 0, code.length > 0, recovery.length > 0].filter(Boolean).length
    if (provided !== 1) throw new AuthvoraError('INVALID_INPUT', 'Password, authenticator code, or recovery code is required.')
    if (password) {
      const hash = await this.users.activePasswordHash(user.id)
      const matches = await passwordsMatch(password, hash, passwordHashOptions(this.config))
      if (!hash || !matches) throw new AuthvoraError('INVALID_CREDENTIALS', 'Current password is incorrect.')
      return
    }
    if (code) {
      if (!(await this.#totpMatches(user.id, code))) throw new AuthvoraError('TOTP_INVALID', INVALID)
      return
    }
    const iso = this.config.now().toISOString()
    if (!(await this.#takeRecovery(user.id, recovery, iso))) throw new AuthvoraError('TOTP_INVALID', INVALID)
  }

  async #totpMatches(userId: string, code: string): Promise<boolean> {
    if (!/^\d{6}$/.test(code)) return false
    const active = await this.secrets.findByStatus(userId, 'active')
    if (!active) return false
    try {
      const raw = decryptSecret(active.ciphertext, requirePepper(this.config))
      return totpMatches(raw, code, this.config.now())
    } catch (error) {
      if (isAuthvoraError(error)) throw error
      return false
    }
  }

  async #takeRecovery(userId: string, recovery: string, iso: string): Promise<boolean> {
    const normalized = normalizeRecoveryCode(recovery)
    if (!normalized) return false
    const presented = hashToken(normalized)
    const rows = await this.secrets.unusedRecoveryCodes(userId)
    let match: string | undefined
    for (const row of rows) {
      if (hashesEqual(row.codeHash, presented) && !match) match = row.id
    }
    if (!match) return false
    return this.secrets.markRecoveryUsed(match, iso)
  }

  #event(event: AuthvoraEvent['event'], userId: string, timestamp: string): AuthvoraEvent {
    return { schemaVersion: 1, eventId: randomUUID(), event, timestamp, userId }
  }

  async #flush(events: AuthvoraEvent[]): Promise<void> {
    if (!this.config.hooks.onEvent) return
    for (const event of events) await this.config.hooks.onEvent(event)
  }
}

function passwordHashOptions(config: ResolvedConfig): PasswordHashOptions {
  return {
    algorithm: config.passwordHash,
    bcryptCost: config.bcryptCost,
    argon2: config.argon2,
  }
}

function splitAmr(value: string): string[] {
  return value.split(',').map((item) => item.trim()).filter((item) => /^[a-z0-9_]{1,32}$/.test(item))
}

function accountActive(user: AuthvoraUser): boolean {
  return !user.disabled && !user.blacklisted && user.deletedAt === null
}

function rethrow(error: unknown): never {
  if (isAuthvoraError(error)) throw error
  const message = error instanceof Error ? error.message : String(error)
  if (/no such table|does not exist|doesn't exist/i.test(message) && /authvora_/i.test(message)) {
    throw new AuthvoraError('MIGRATIONS_PENDING', 'Run migrate before using identity methods.')
  }
  throw sanitizeDbError(error)
}
