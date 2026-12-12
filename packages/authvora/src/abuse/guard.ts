import type { ResolvedConfig } from '../config.js'
import { AuthvoraError, isAuthvoraError, sanitizeDbError } from '../errors.js'
import { hashToken } from '../identity/jwt.js'
import type { RequestContext } from '../identity/types.js'
import type { AuthvoraStore } from '../storage/store.js'
import { AuthAttemptRepository, type AbuseAction, type AttemptRow } from './repository.js'

export interface AbuseDecision {
  locked: boolean
  retryAfterSeconds: number
}

const OPEN: AbuseDecision = { locked: false, retryAfterSeconds: 0 }

export class AuthAttemptGuard {
  private readonly repo: AuthAttemptRepository

  constructor(
    store: AuthvoraStore,
    private readonly config: ResolvedConfig,
  ) {
    this.repo = new AuthAttemptRepository(store)
  }

  enabled(): boolean {
    return this.config.features.includes('login-abuse-protection')
  }

  async captcha(action: 'signup' | 'login' | 'otp', context: RequestContext, email: string | null): Promise<void> {
    const hook = this.config.hooks.captchaVerify
    if (typeof hook !== 'function') return
    let result: boolean | void
    try {
      result = await hook({
        action,
        token: cleanToken(context.captchaToken),
        email,
        ip: cleanIp(context.ip),
      })
    } catch (error) {
      if (isAuthvoraError(error)) throw error
      throw new AuthvoraError('INVALID_INPUT', 'CAPTCHA verification failed.')
    }
    if (result === false) throw new AuthvoraError('INVALID_INPUT', 'CAPTCHA verification failed.')
  }

  async blocked(action: AbuseAction, email: string | null, ip: string | null | undefined): Promise<AbuseDecision> {
    return this.#apply(action, email, ip, false)
  }

  async record(action: AbuseAction, email: string | null, ip: string | null | undefined): Promise<AbuseDecision> {
    return this.#apply(action, email, ip, true)
  }

  async clear(action: AbuseAction, email: string | null): Promise<void> {
    if (!this.enabled() || !email) return
    try {
      await this.repo.delete(`e:${hashToken(email)}`, action)
    } catch (error) {
      rethrowAbuse(error)
    }
  }

  async #apply(action: AbuseAction, email: string | null, ip: string | null | undefined, increment: boolean): Promise<AbuseDecision> {
    if (!this.enabled()) return OPEN
    const keys = attemptKeys(email, ip)
    if (keys.length === 0) return OPEN
    const now = this.config.now()
    const iso = now.toISOString()
    let locked = false
    let retryAfterSeconds = 0
    try {
      for (const key of keys) {
        const decision = await this.#touch(key, action, now, iso, increment)
        if (decision.locked) {
          locked = true
          retryAfterSeconds = Math.max(retryAfterSeconds, decision.retryAfterSeconds)
        }
      }
    } catch (error) {
      rethrowAbuse(error)
    }
    return locked ? { locked: true, retryAfterSeconds } : OPEN
  }

  async #touch(key: string, action: AbuseAction, now: Date, iso: string, increment: boolean): Promise<AbuseDecision> {
    for (let attempt = 0; attempt < 8; attempt += 1) {
      const row = await this.repo.get(key, action)
      const view = interpret(row, now, this.config.loginAbuse.windowMinutes)
      if (view.locked) return { locked: true, retryAfterSeconds: view.retryAfterSeconds }
      if (!increment) return OPEN
      const count = view.fresh ? 1 : view.count + 1
      const windowStartedAt = view.fresh ? iso : view.windowStartedAt
      const lockedUntil = count >= this.config.loginAbuse.maxFailures
        ? new Date(now.getTime() + this.config.loginAbuse.windowMinutes * 60_000).toISOString()
        : null
      const wrote = await this.repo.compareAndSet({ key, action, count, windowStartedAt, lockedUntil }, row)
      if (!wrote) continue
      if (!lockedUntil) return OPEN
      return { locked: true, retryAfterSeconds: this.config.loginAbuse.windowMinutes * 60 }
    }
    throw new AuthvoraError('DATABASE_UNREACHABLE', 'Database connection failed.')
  }
}

export function accountLocked(decision: AbuseDecision): AuthvoraError {
  return new AuthvoraError('ACCOUNT_TEMPORARILY_LOCKED', 'Sign-in is temporarily locked. Try again later.', retryDetails(decision))
}

export function rateLimited(decision: AbuseDecision): AuthvoraError {
  return new AuthvoraError('RATE_LIMITED', 'Too many attempts. Try again later.', retryDetails(decision))
}

function retryDetails(decision: AbuseDecision): Record<string, unknown> {
  if (decision.retryAfterSeconds <= 0) return {}
  return { retryAfterSeconds: decision.retryAfterSeconds }
}

function attemptKeys(email: string | null, ip: string | null | undefined): string[] {
  const keys: string[] = []
  if (email) keys.push(`e:${hashToken(email)}`)
  const address = cleanIp(ip)
  if (address) keys.push(`i:${hashToken(address)}`)
  return keys
}

function cleanIp(value: string | null | undefined): string | null {
  if (typeof value !== 'string') return null
  const ip = value.trim().toLowerCase()
  if (!ip || ip.length > 64 || !/^[a-z0-9:.-]+$/.test(ip)) return null
  return ip
}

function cleanToken(value: string | null | undefined): string | null {
  if (typeof value !== 'string') return null
  const token = value.trim()
  if (!token || token.length > 4096) return null
  return token
}

function interpret(
  row: AttemptRow | undefined,
  now: Date,
  windowMinutes: number,
): { locked: boolean; fresh: boolean; count: number; windowStartedAt: string; retryAfterSeconds: number } {
  if (!row) return { locked: false, fresh: true, count: 0, windowStartedAt: '', retryAfterSeconds: 0 }
  if (row.lockedUntil && row.lockedUntil > now.toISOString()) {
    const retryAfterSeconds = Math.max(1, Math.ceil((Date.parse(row.lockedUntil) - now.getTime()) / 1000))
    return { locked: true, fresh: false, count: row.count, windowStartedAt: row.windowStartedAt, retryAfterSeconds }
  }
  const started = Date.parse(row.windowStartedAt)
  if (!Number.isFinite(started) || started + windowMinutes * 60_000 <= now.getTime()) {
    return { locked: false, fresh: true, count: 0, windowStartedAt: '', retryAfterSeconds: 0 }
  }
  return { locked: false, fresh: false, count: row.count, windowStartedAt: row.windowStartedAt, retryAfterSeconds: 0 }
}

function rethrowAbuse(error: unknown): never {
  if (isAuthvoraError(error)) throw error
  const message = error instanceof Error ? error.message : String(error)
  if (/no such table|does not exist|doesn't exist/i.test(message) && /authvora_/i.test(message)) {
    throw new AuthvoraError('MIGRATIONS_PENDING', 'Run migrate before using identity methods.')
  }
  throw sanitizeDbError(error)
}
