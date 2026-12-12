import { resolveConfig, redactConfig, type AuthMode, type AuthvoraConfigInput, type CookieSettings, type ResolvedConfig } from '../config.js'
import { AuthvoraError, sanitizeDbError } from '../errors.js'
import { IdentityService } from '../identity/service.js'
import { loginMethodsReport, oauthStatus, type LoginMethodsDiscovery } from '../oauth/login-methods.js'
import { OAuthService } from '../oauth/service.js'
import type { OAuthAuthorizeInput, OAuthCallbackInput, OAuthCallbackResult, OAuthProviderStatus } from '../oauth/types.js'
import type { EmailVerificationStatus } from '../email/lockout.js'
import type {
  AuthvoraUser,
  ChangePasswordInput,
  CreateSessionInput,
  IssuedSession,
  LoginInput,
  PasswordResetInput,
  RequestContext,
  SessionSummary,
  SignupInput,
  UpdateProfileInput,
  VerificationSendResult,
  VerifiedAccess,
} from '../identity/types.js'
import { featureListReport, type FeatureListReport } from '../features/list.js'
import type { FeatureId } from '../features/registry.js'
import { openDriver } from '../storage/driver.js'
import { readMigrationStatus, runMigrations, type FeatureMigrationReport } from '../storage/migrations.js'
import { AuthvoraStore } from '../storage/store.js'
import { connectionFailure, runDoctor, type DoctorReport } from './doctor.js'

export type { DoctorReport } from './doctor.js'
export type { FeatureMigrationReport } from '../storage/migrations.js'

export interface MigrateResult extends FeatureMigrationReport {
  changed: string[]
}

export interface SessionTransport {
  authMode: AuthMode
  cookies: CookieSettings
  accessTtlSeconds: number
  refreshTtlSeconds: number
}

export class Authvora {
  readonly features: {
    readonly selected: readonly FeatureId[]
    list: () => FeatureListReport
  }

  readonly users: {
    signup: (input: SignupInput, context?: RequestContext) => Promise<IssuedSession>
    login: (input: LoginInput, context?: RequestContext) => Promise<IssuedSession>
    updateProfile: (userId: string, input: UpdateProfileInput) => Promise<AuthvoraUser>
    get: (userId: string) => Promise<AuthvoraUser | null>
    changePassword: (input: ChangePasswordInput) => Promise<{ ok: true }>
  }

  readonly sessions: {
    create: (input: CreateSessionInput) => Promise<IssuedSession>
    refresh: (refreshToken: string, context?: RequestContext) => Promise<IssuedSession>
    logout: (token: string, context?: RequestContext) => Promise<{ ok: true }>
    verifyAccess: (accessToken: string) => Promise<VerifiedAccess>
    listForUser: (userId: string) => Promise<SessionSummary[]>
    revoke: (sessionId: string) => Promise<{ revoked: boolean }>
    revokeAllForUser: (userId: string) => Promise<{ revoked: number }>
  }

  readonly email: {
    send: (accessToken: string) => Promise<VerificationSendResult>
    confirm: (token: string, context?: RequestContext) => Promise<IssuedSession>
    lockoutStatus: (userId: string) => Promise<EmailVerificationStatus>
  }

  readonly password: {
    requestReset: (email: string) => Promise<{ message: string }>
    reset: (input: PasswordResetInput) => Promise<{ ok: true }>
  }

  readonly loginMethods: {
    get: () => LoginMethodsDiscovery
  }

  readonly oauth: {
    status: (provider: string) => OAuthProviderStatus
    authorize: (provider: string, input?: OAuthAuthorizeInput) => Promise<{ authorizationUrl: string }>
    callback: (provider: string, input?: OAuthCallbackInput) => Promise<OAuthCallbackResult>
    exchange: (provider: string, code: string, context?: RequestContext) => Promise<IssuedSession>
    unlink: (provider: string, accessToken: string, context?: RequestContext) => Promise<{ ok: true }>
  }

  #config: ResolvedConfig
  #store?: AuthvoraStore
  #closed = false
  #ready: Promise<void>
  #tail: Promise<void> = Promise.resolve()

  constructor(input: AuthvoraConfigInput) {
    this.#config = resolveConfig(input)
    const run = <T>(fn: (service: IdentityService) => Promise<T>): Promise<T> => this.#enqueue(() => this.#withIdentity(fn))
    const runOAuth = <T>(fn: (oauth: OAuthService) => Promise<T>): Promise<T> => this.#enqueue(() => this.#withOAuth(fn))
    this.users = {
      signup: (input, context) => run((service) => service.signup(input, context)),
      login: (input, context) => run((service) => service.login(input, context)),
      updateProfile: (userId, input) => run((service) => service.updateProfile(userId, input)),
      get: (userId) => run((service) => service.get(userId)),
      changePassword: (input) => run((service) => service.changePassword(input)),
    }
    this.sessions = {
      create: (input) => run((service) => service.createSession(input)),
      refresh: (refreshToken, context) => run((service) => service.refresh(refreshToken, context)),
      logout: (token, context) => run((service) => service.logout(token, context)),
      verifyAccess: (accessToken) => run((service) => service.verifyAccess(accessToken)),
      listForUser: (userId) => run((service) => service.listForUser(userId)),
      revoke: (sessionId) => run((service) => service.revoke(sessionId)),
      revokeAllForUser: (userId) => run((service) => service.revokeAllForUser(userId)),
    }
    this.email = {
      send: (accessToken) => run((service) => service.sendVerification(accessToken)),
      confirm: (token, context) => run((service) => service.confirmEmail(token, context)),
      lockoutStatus: (userId) => run((service) => service.lockoutStatus(userId)),
    }
    this.password = {
      requestReset: (email) => run((service) => service.requestPasswordReset(email)),
      reset: (input) => run((service) => service.resetPassword(input)),
    }
    this.loginMethods = {
      get: () => loginMethodsReport(this.#config),
    }
    this.oauth = {
      status: (provider) => oauthStatus(this.#config, provider),
      authorize: (provider, input) => runOAuth((oauth) => oauth.authorize(provider, input)),
      callback: (provider, input) => runOAuth((oauth) => oauth.callback(provider, input)),
      exchange: (provider, code, context) => runOAuth((oauth) => oauth.exchange(provider, code, context)),
      unlink: (provider, accessToken, context) => runOAuth((oauth) => oauth.unlink(provider, accessToken, context)),
    }
    this.features = {
      selected: this.#config.features,
      list: () => featureListReport(),
    }
    const opening = this.#open()
    this.#ready = opening
    opening.catch(() => undefined)
  }

  async #open(): Promise<void> {
    let driver
    try {
      driver = await openDriver(this.#config.databaseUrl, this.#config.sqliteDriver ? { sqlite: this.#config.sqliteDriver } : undefined)
    } catch (error) {
      throw sanitizeDbError(error)
    }
    this.#store = new AuthvoraStore(driver, this.#config.now)
    if (!this.#config.autoMigrate) return
    try {
      await runMigrations(this.#store, this.#config.features)
    } catch (error) {
      throw sanitizeDbError(error, 'MIGRATION_FAILED')
    }
  }

  #enqueue<T>(fn: () => Promise<T>): Promise<T> {
    const run = this.#tail.then(fn, fn)
    this.#tail = run.then(() => undefined, () => undefined)
    return run
  }

  async #readyStore(): Promise<AuthvoraStore> {
    try {
      await this.#ready
    } catch (error) {
      throw sanitizeDbError(error)
    }
    if (!this.#store) throw new AuthvoraError('DATABASE_UNREACHABLE', 'Database connection failed.')
    return this.#store
  }

  redactedConfig(): Record<string, unknown> {
    return redactConfig(this.#config)
  }

  transport(): SessionTransport {
    return {
      authMode: this.#config.authMode,
      cookies: this.#config.cookies,
      accessTtlSeconds: this.#config.accessTtlSeconds,
      refreshTtlSeconds: this.#config.refreshTtlSeconds,
    }
  }

  async #withIdentity<T>(fn: (service: IdentityService) => Promise<T>): Promise<T> {
    const store = await this.#readyStore()
    return fn(new IdentityService(store, this.#config))
  }

  async #withOAuth<T>(fn: (oauth: OAuthService) => Promise<T>): Promise<T> {
    const store = await this.#readyStore()
    const identity = new IdentityService(store, this.#config)
    return fn(new OAuthService(store, this.#config, identity))
  }

  async migrate(): Promise<MigrateResult> {
    return this.#enqueue(async () => {
      const store = await this.#readyStore()
      try {
        const changed = await runMigrations(store, this.#config.features)
        const status = await readMigrationStatus(store.db, this.#config.features)
        return { ...status, changed }
      } catch (error) {
        throw sanitizeDbError(error, 'MIGRATION_FAILED')
      }
    })
  }

  async migrationStatus(): Promise<FeatureMigrationReport> {
    return this.#enqueue(async () => {
      const store = await this.#readyStore()
      return readMigrationStatus(store.db, this.#config.features)
    })
  }

  async doctor(): Promise<DoctorReport> {
    return this.#enqueue(async () => {
      try {
        const store = await this.#readyStore()
        return await runDoctor(store, this.#config)
      } catch (error) {
        return connectionFailure(this.#config, error)
      }
    })
  }

  async close(): Promise<void> {
    await this.#enqueue(async () => {
      try {
        await this.#ready
      } catch {
        return
      }
      if (this.#closed || !this.#store) return
      this.#closed = true
      await this.#store.close()
    })
  }
}

export function createAuthvora(input: AuthvoraConfigInput): Authvora {
  const databaseUrl = input?.storage?.databaseUrl
  if (typeof databaseUrl !== 'string' || databaseUrl.trim() === '') {
    throw new AuthvoraError('INVALID_CONFIG', 'storage.databaseUrl is required.')
  }
  return new Authvora(input)
}
