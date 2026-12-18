import { resolveConfig, redactConfig, type AuthMode, type AuthvoraConfigInput, type CookieSettings, type ResolvedConfig } from '../config.js'
import { publicJwks, type PublicJwk } from '../identity/jwt.js'
import { AuthvoraError, sanitizeDbError } from '../errors.js'
import { IdentityService } from '../identity/service.js'
import { loginMethodsReport, oauthStatus, type LoginMethodsDiscovery } from '../oauth/login-methods.js'
import { EmailOtpService } from '../email-otp/service.js'
import { AccountService } from '../account/service.js'
import type { AdminUserPage, GdprExport } from '../account/types.js'
import { ApiKeyService } from '../api-keys/service.js'
import type { ApiKeyMeta, ApiKeyPrincipal, ApiKeyRotation } from '../api-keys/types.js'
import { TenancyService } from '../tenancy/service.js'
import { McpOAuthService } from '../mcp/service.js'
import { verifyWebhookSignature, type VerifyWebhookSignatureInput } from '../webhooks/sign.js'
import { enqueueWebhookEvent, WebhookService, type WebhookDeliveryReport, type WebhookEndpoint, type WebhookEndpointCreated, type WebhookEndpointInput } from '../webhooks/service.js'
import type { McpAccess, McpAuthorizeInput, McpClientRegistration, McpContinueInput, McpRedirect, McpTokenResult } from '../mcp/types.js'
import type { McpAuthorizationServerMetadata } from '../mcp/urls.js'
import { OAuthService } from '../oauth/service.js'
import { TotpService } from '../totp/service.js'
import { PasskeyService, type PasskeyRegisterResult, type PasskeySummary } from '../webauthn/service.js'
import type { OAuthAuthorizeInput, OAuthCallbackInput, OAuthCallbackResult, OAuthProviderStatus } from '../oauth/types.js'
import type { EmailVerificationStatus } from '../email/lockout.js'
import type {
  AuthvoraEvent,
  AuthvoraUser,
  ChangePasswordInput,
  CreateSessionInput,
  EmailChangeRequest,
  EmailChangeRequestResult,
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
import type { Tenant, TenantAccess, TenantInvite, TenantInviteCreated, TenantMember, TenantSummary } from '../tenancy/types.js'
import { featureListReport, type FeatureListReport } from '../features/list.js'
import type { FeatureId } from '../features/registry.js'
import { openDriver } from '../storage/driver.js'
import { readMigrationStatus, runMigrations, type FeatureMigrationReport } from '../storage/migrations.js'
import { AuthvoraStore } from '../storage/store.js'
import { ImportService, type ImportReport } from '../import/service.js'
import { connectionFailure, runDoctor, type DoctorReport } from './doctor.js'

export type { DoctorReport } from './doctor.js'
export type { FeatureMigrationReport } from '../storage/migrations.js'

export interface MigrateResult extends FeatureMigrationReport {
  changed: string[]
}

export type { ImportReport } from '../import/service.js'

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
    disable: (userId: string, context?: RequestContext) => Promise<{ ok: true }>
    blacklist: (userId: string, context?: RequestContext) => Promise<{ ok: true }>
    softDelete: (userId: string, context?: RequestContext) => Promise<{ ok: true }>
    hardDelete: (userId: string, context?: RequestContext) => Promise<{ ok: true }>
    exportGdpr: (userId: string) => Promise<GdprExport>
  }

  readonly sessions: {
    create: (input: CreateSessionInput) => Promise<IssuedSession>
    refresh: (refreshToken: string, context?: RequestContext) => Promise<IssuedSession>
    logout: (token: string, context?: RequestContext) => Promise<{ ok: true }>
    verifyAccess: (accessToken: string, options?: { tenantId?: string | null }) => Promise<VerifiedAccess>
    listForUser: (userId: string) => Promise<SessionSummary[]>
    revoke: (sessionId: string, context?: RequestContext) => Promise<{ revoked: boolean }>
    revokeForUser: (userId: string, sessionId: string, context?: RequestContext) => Promise<{ revoked: boolean }>
    revokeAllForUser: (userId: string, options?: { exceptSessionId?: string }, context?: RequestContext) => Promise<{ revoked: number }>
  }

  readonly email: {
    send: (accessToken: string) => Promise<VerificationSendResult>
    confirm: (token: string, context?: RequestContext) => Promise<IssuedSession>
    lockoutStatus: (userId: string) => Promise<EmailVerificationStatus>
    requestChange: (accessToken: string, input: EmailChangeRequest, context?: RequestContext) => Promise<EmailChangeRequestResult>
    confirmChange: (input: { token: string }, context?: RequestContext) => Promise<{ ok: true }>
  }

  readonly password: {
    requestReset: (email: string, context?: RequestContext) => Promise<{ message: string }>
    reset: (input: PasswordResetInput) => Promise<{ ok: true }>
  }

  readonly loginMethods: {
    get: () => LoginMethodsDiscovery
  }

  readonly passkeys: {
    registerBegin: (accessToken: string | undefined, input?: Record<string, unknown>) => Promise<Record<string, unknown>>
    registerFinish: (accessToken: string | undefined, body: unknown, context?: RequestContext) => Promise<PasskeyRegisterResult>
    authenticateBegin: (accessToken: string | undefined, input?: Record<string, unknown>) => Promise<Record<string, unknown>>
    authenticateFinish: (accessToken: string | undefined, body: unknown, context?: RequestContext) => Promise<IssuedSession | { ok: true }>
    list: (accessToken: string) => Promise<{ passkeys: PasskeySummary[] }>
    remove: (accessToken: string, id: string, context?: RequestContext) => Promise<{ ok: true }>
  }

  readonly totp: {
    enrollBegin: (input: { accessToken?: string; mfaToken?: string }) => Promise<{ secret: string; otpauthUri: string }>
    enrollConfirm: (input: { accessToken?: string; mfaToken?: string; code?: string }, context?: RequestContext) => Promise<{ recoveryCodes: string[]; session?: IssuedSession }>
    verify: (input: { mfaToken?: string; code?: string; recoveryCode?: string }, context?: RequestContext) => Promise<IssuedSession>
    disable: (input: { accessToken?: string; password?: string; code?: string; recoveryCode?: string }, context?: RequestContext) => Promise<{ ok: true }>
    regenerate: (input: { accessToken?: string; password?: string; code?: string; recoveryCode?: string }) => Promise<{ recoveryCodes: string[] }>
  }

  readonly emailOtp: {
    request: (email: string, context?: RequestContext) => Promise<{ message: string }>
    verify: (input: { email?: string; code?: string; acceptedTermsAndPrivacy?: boolean }, context?: RequestContext) => Promise<IssuedSession>
  }

  readonly tenants: {
    list: (accessToken: string) => Promise<{ tenants: TenantSummary[] }>
    create: (accessToken: string, input: { name?: unknown }, context?: RequestContext) => Promise<{ tenant: Tenant }>
    get: (accessToken: string, tenantId: string) => Promise<TenantAccess>
    rename: (accessToken: string, tenantId: string, input: { name?: unknown }, context?: RequestContext) => Promise<TenantAccess>
    members: (accessToken: string, tenantId: string) => Promise<{ members: TenantMember[]; invites: TenantInvite[] }>
    setRole: (accessToken: string, tenantId: string, userId: string, role: unknown, context?: RequestContext) => Promise<{ member: TenantMember }>
    removeMember: (accessToken: string, tenantId: string, userId: string, context?: RequestContext) => Promise<{ ok: true }>
    invite: (accessToken: string, tenantId: string, input: { email?: unknown }, context?: RequestContext) => Promise<TenantInviteCreated>
    resendInvite: (accessToken: string, tenantId: string, inviteId: string, context?: RequestContext) => Promise<TenantInviteCreated>
    revokeInvite: (accessToken: string, tenantId: string, inviteId: string, context?: RequestContext) => Promise<{ ok: true }>
    acceptInvite: (accessToken: string, token: unknown, context?: RequestContext) => Promise<TenantAccess>
    transferFounder: (accessToken: string, tenantId: string, input: { userId?: unknown }, context?: RequestContext) => Promise<TenantAccess>
  }

  readonly apiKeys: {
    rotate: (accessToken: string, tenantId: string, context?: RequestContext) => Promise<ApiKeyRotation>
    getMeta: (accessToken: string, tenantId: string) => Promise<ApiKeyMeta>
    verify: (raw: string) => Promise<ApiKeyPrincipal>
  }

  readonly admin: {
    users: {
      search: (accessToken: string, input?: { q?: unknown; cursor?: unknown; limit?: unknown }) => Promise<AdminUserPage>
      get: (accessToken: string, userId: string) => Promise<AuthvoraUser>
    }
  }

  readonly mcp: {
    metadata: (issuer: string) => Promise<McpAuthorizationServerMetadata>
    register: (body: unknown) => Promise<McpClientRegistration>
    authorize: (input: McpAuthorizeInput) => Promise<McpRedirect>
    continueAuthorization: (input: McpContinueInput) => Promise<McpRedirect>
    token: (body: unknown, authorizationHeader?: string) => Promise<McpTokenResult>
    revoke: (body: unknown, authorizationHeader?: string) => Promise<Record<string, never>>
    verifyAccess: (token: string) => Promise<McpAccess | null>
  }

  readonly webhooks: {
    upsertEndpoint: (input: WebhookEndpointInput) => Promise<WebhookEndpoint | WebhookEndpointCreated>
    listEndpoints: () => Promise<{ endpoints: WebhookEndpoint[] }>
    deleteEndpoint: (id: string) => Promise<{ ok: true }>
    deliverDue: () => Promise<WebhookDeliveryReport>
    verifySignature: (input: VerifyWebhookSignatureInput) => boolean
  }

  readonly import: {
    users: (input: unknown) => Promise<ImportReport>
    tenants: (input: unknown) => Promise<ImportReport>
    members: (input: unknown) => Promise<ImportReport>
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
  #stopping = false
  #polling = false
  #poller?: ReturnType<typeof setInterval>
  #ready: Promise<void>
  #tail: Promise<void> = Promise.resolve()

  constructor(input: AuthvoraConfigInput) {
    this.#config = resolveConfig(input)
    const run = <T>(fn: (service: IdentityService) => Promise<T>): Promise<T> => this.#enqueue(() => this.#withIdentity(fn))
    const runOAuth = <T>(fn: (oauth: OAuthService) => Promise<T>): Promise<T> => this.#enqueue(() => this.#withOAuth(fn))
    const runPasskeys = <T>(fn: (passkeys: PasskeyService) => Promise<T>): Promise<T> => this.#enqueue(() => this.#withPasskeys(fn))
    const runTotp = <T>(fn: (totp: TotpService) => Promise<T>): Promise<T> => this.#enqueue(() => this.#withTotp(fn))
    const runEmailOtp = <T>(fn: (emailOtp: EmailOtpService) => Promise<T>): Promise<T> => this.#enqueue(() => this.#withEmailOtp(fn))
    const runTenancy = <T>(fn: (tenants: TenancyService) => Promise<T>): Promise<T> => this.#enqueue(() => this.#withTenancy(fn))
    const runAccount = <T>(fn: (account: AccountService) => Promise<T>): Promise<T> => this.#enqueue(() => this.#withAccount(fn))
    const runApiKeys = <T>(fn: (apiKeys: ApiKeyService) => Promise<T>): Promise<T> => this.#enqueue(() => this.#withApiKeys(fn))
    const runMcp = <T>(fn: (mcp: McpOAuthService) => Promise<T>): Promise<T> => this.#enqueue(() => this.#withMcp(fn))
    const runWebhooks = <T>(fn: (webhooks: WebhookService) => Promise<T>): Promise<T> => this.#enqueue(() => this.#withWebhooks(fn))
    const runImport = <T>(fn: (importer: ImportService) => Promise<T>): Promise<T> => this.#enqueue(() => this.#withImport(fn))
    this.users = {
      signup: (input, context) => run((service) => service.signup(input, context)),
      login: (input, context) => run((service) => service.login(input, context)),
      updateProfile: (userId, input) => run((service) => service.updateProfile(userId, input)),
      get: (userId) => run((service) => service.get(userId)),
      changePassword: (input) => run((service) => service.changePassword(input)),
      disable: (userId, context) => runAccount((account) => account.disable(userId, context)),
      blacklist: (userId, context) => runAccount((account) => account.blacklist(userId, context)),
      softDelete: (userId, context) => runAccount((account) => account.softDelete(userId, context)),
      hardDelete: (userId, context) => runAccount((account) => account.hardDelete(userId, context)),
      exportGdpr: (userId) => runAccount((account) => account.exportGdpr(userId)),
    }
    this.sessions = {
      create: (input) => run((service) => service.createSession(input)),
      refresh: (refreshToken, context) => run((service) => service.refresh(refreshToken, context)),
      logout: (token, context) => run((service) => service.logout(token, context)),
      verifyAccess: (accessToken, options) => run((service) => service.verifyAccess(accessToken, options)),
      listForUser: (userId) => run((service) => service.listForUser(userId)),
      revoke: (sessionId, context) => run((service) => service.revoke(sessionId, context)),
      revokeForUser: (userId, sessionId, context) => run((service) => service.revokeForUser(userId, sessionId, context)),
      revokeAllForUser: (userId, options, context) => run((service) => service.revokeAllForUser(userId, options, context)),
    }
    this.email = {
      send: (accessToken) => run((service) => service.sendVerification(accessToken)),
      confirm: (token, context) => run((service) => service.confirmEmail(token, context)),
      lockoutStatus: (userId) => run((service) => service.lockoutStatus(userId)),
      requestChange: (accessToken, input, context) => run((service) => service.requestEmailChange(accessToken, input, context)),
      confirmChange: (input, context) => run((service) => service.confirmEmailChange(input, context)),
    }
    this.password = {
      requestReset: (email, context) => run((service) => service.requestPasswordReset(email, context)),
      reset: (input) => run((service) => service.resetPassword(input)),
    }
    this.loginMethods = {
      get: () => loginMethodsReport(this.#config),
    }
    this.passkeys = {
      registerBegin: (accessToken, input) => runPasskeys((passkeys) => passkeys.registerBegin(accessToken, input ?? {})),
      registerFinish: (accessToken, body, context) => runPasskeys((passkeys) => passkeys.registerFinish(accessToken, body, context)),
      authenticateBegin: (accessToken, input) => runPasskeys((passkeys) => passkeys.authenticateBegin(accessToken, input ?? {})),
      authenticateFinish: (accessToken, body, context) => runPasskeys((passkeys) => passkeys.authenticateFinish(accessToken, body, context)),
      list: (accessToken) => runPasskeys((passkeys) => passkeys.list(accessToken)),
      remove: (accessToken, id, context) => runPasskeys((passkeys) => passkeys.remove(accessToken, id, context)),
    }
    this.totp = {
      enrollBegin: (input) => runTotp((totp) => totp.enrollBegin(input)),
      enrollConfirm: (input, context) => runTotp((totp) => totp.enrollConfirm(input, context)),
      verify: (input, context) => runTotp((totp) => totp.verify(input, context)),
      disable: (input, context) => runTotp((totp) => totp.disable(input, context)),
      regenerate: (input) => runTotp((totp) => totp.regenerate(input)),
    }
    this.emailOtp = {
      request: (email, context) => runEmailOtp((emailOtp) => emailOtp.request(email, context)),
      verify: (input, context) => runEmailOtp((emailOtp) => emailOtp.verify(input, context)),
    }
    this.tenants = {
      list: (accessToken) => runTenancy((tenants) => tenants.list(accessToken)),
      create: (accessToken, input, context) => runTenancy((tenants) => tenants.create(accessToken, input, context)),
      get: (accessToken, tenantId) => runTenancy((tenants) => tenants.get(accessToken, tenantId)),
      rename: (accessToken, tenantId, input, context) => runTenancy((tenants) => tenants.rename(accessToken, tenantId, input, context)),
      members: (accessToken, tenantId) => runTenancy((tenants) => tenants.members(accessToken, tenantId)),
      setRole: (accessToken, tenantId, userId, role, context) => runTenancy((tenants) => tenants.setRole(accessToken, tenantId, userId, role, context)),
      removeMember: (accessToken, tenantId, userId, context) => runTenancy((tenants) => tenants.removeMember(accessToken, tenantId, userId, context)),
      invite: (accessToken, tenantId, input, context) => runTenancy((tenants) => tenants.invite(accessToken, tenantId, input, context)),
      resendInvite: (accessToken, tenantId, inviteId, context) => runTenancy((tenants) => tenants.resendInvite(accessToken, tenantId, inviteId, context)),
      revokeInvite: (accessToken, tenantId, inviteId, context) => runTenancy((tenants) => tenants.revokeInvite(accessToken, tenantId, inviteId, context)),
      acceptInvite: (accessToken, token, context) =>
        this.#enqueue(() => this.#withTenancy((tenants) => tenants.stageAccept(accessToken, token, context))).then(async (staged) => {
          await staged.flush()
          return this.#enqueue(() => this.#withTenancy((tenants) => tenants.get(accessToken, staged.tenantId)))
        }),
      transferFounder: (accessToken, tenantId, input, context) => runTenancy((tenants) => tenants.transferFounder(accessToken, tenantId, input, context)),
    }
    this.apiKeys = {
      rotate: (accessToken, tenantId, context) => runApiKeys((apiKeys) => apiKeys.rotate(accessToken, tenantId, context)),
      getMeta: (accessToken, tenantId) => runApiKeys((apiKeys) => apiKeys.getMeta(accessToken, tenantId)),
      verify: (raw) => runApiKeys((apiKeys) => apiKeys.verify(raw)),
    }
    this.admin = {
      users: {
        search: (accessToken, input) => runAccount((account) => account.searchUsers(accessToken, input)),
        get: (accessToken, userId) => runAccount((account) => account.getUser(accessToken, userId)),
      },
    }
    this.mcp = {
      metadata: (issuer) => runMcp(async (mcp) => mcp.metadata(issuer)),
      register: (body) => runMcp((mcp) => mcp.register(body)),
      authorize: (input) => runMcp((mcp) => mcp.authorize(input)),
      continueAuthorization: (input) => runMcp((mcp) => mcp.continueAuthorization(input)),
      token: (body, authorizationHeader) => runMcp((mcp) => mcp.token(body, authorizationHeader)),
      revoke: (body, authorizationHeader) => runMcp((mcp) => mcp.revoke(body, authorizationHeader)),
      verifyAccess: (token) => runMcp((mcp) => mcp.verifyAccess(token)),
    }
    this.webhooks = {
      upsertEndpoint: (input) => runWebhooks((webhooks) => webhooks.upsertEndpoint(input)),
      listEndpoints: () => runWebhooks((webhooks) => webhooks.listEndpoints()),
      deleteEndpoint: (id) => runWebhooks((webhooks) => webhooks.deleteEndpoint(id)),
      deliverDue: () => runWebhooks((webhooks) => webhooks.deliverDue()),
      verifySignature: (input) => verifyWebhookSignature(input),
    }
    this.import = {
      users: (input) => runImport((importer) => importer.users(input)),
      tenants: (input) => runImport((importer) => importer.tenants(input)),
      members: (input) => runImport((importer) => importer.members(input)),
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
    if (this.#config.autoMigrate) {
      try {
        await runMigrations(this.#store, this.#config.features)
      } catch (error) {
        throw sanitizeDbError(error, 'MIGRATION_FAILED')
      }
    }
    this.#wireWebhookHooks()
    this.#startWebhookPoller()
  }

  #wireWebhookHooks(): void {
    if (!this.#store || !this.#config.features.includes('webhooks')) return
    const store = this.#store
    const config = this.#config
    const host = config.hooks.onEvent
    this.#config = {
      ...config,
      hooks: {
        ...config.hooks,
        onEvent: async (event: AuthvoraEvent) => {
          let failure: unknown
          try {
            await enqueueWebhookEvent(store, config, event)
          } catch (error) {
            failure = error
          }
          if (host) await host(event)
          if (failure) throw failure
        },
      },
    }
  }

  #startWebhookPoller(): void {
    if (!this.#config.features.includes('webhooks') || !this.#config.webhooks.autoDeliver) return
    this.#poller = setInterval(() => {
      if (this.#stopping || this.#polling) return
      this.#polling = true
      void this.#enqueue(async () => {
        try {
          if (this.#stopping) return
          await this.#withWebhooks((webhooks) => webhooks.deliverDue())
        } catch {
          return
        } finally {
          this.#polling = false
        }
      })
    }, this.#config.webhooks.pollIntervalMs)
    this.#poller.unref()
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

  jwks(): { keys: PublicJwk[] } {
    return publicJwks(this.#config.jwt.signer)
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

  async #withPasskeys<T>(fn: (passkeys: PasskeyService) => Promise<T>): Promise<T> {
    const store = await this.#readyStore()
    const identity = new IdentityService(store, this.#config)
    return fn(new PasskeyService(store, this.#config, identity))
  }

  async #withTotp<T>(fn: (totp: TotpService) => Promise<T>): Promise<T> {
    const store = await this.#readyStore()
    const identity = new IdentityService(store, this.#config)
    return fn(new TotpService(store, this.#config, identity))
  }

  async #withEmailOtp<T>(fn: (emailOtp: EmailOtpService) => Promise<T>): Promise<T> {
    const store = await this.#readyStore()
    const identity = new IdentityService(store, this.#config)
    return fn(new EmailOtpService(store, this.#config, identity))
  }

  async #withTenancy<T>(fn: (tenants: TenancyService) => Promise<T>): Promise<T> {
    const store = await this.#readyStore()
    const identity = new IdentityService(store, this.#config)
    return fn(new TenancyService(store, this.#config, identity))
  }

  async #withAccount<T>(fn: (account: AccountService) => Promise<T>): Promise<T> {
    const store = await this.#readyStore()
    const identity = new IdentityService(store, this.#config)
    return fn(new AccountService(store, this.#config, identity))
  }

  async #withApiKeys<T>(fn: (apiKeys: ApiKeyService) => Promise<T>): Promise<T> {
    const store = await this.#readyStore()
    const identity = new IdentityService(store, this.#config)
    return fn(new ApiKeyService(store, this.#config, identity))
  }

  async #withWebhooks<T>(fn: (webhooks: WebhookService) => Promise<T>): Promise<T> {
    const store = await this.#readyStore()
    return fn(new WebhookService(store, this.#config))
  }

  async #withMcp<T>(fn: (mcp: McpOAuthService) => Promise<T>): Promise<T> {
    const store = await this.#readyStore()
    const identity = new IdentityService(store, this.#config)
    return fn(new McpOAuthService(store, this.#config, identity))
  }

  async #withImport<T>(fn: (importer: ImportService) => Promise<T>): Promise<T> {
    const store = await this.#readyStore()
    return fn(new ImportService(store, this.#config))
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
    this.#stopping = true
    if (this.#poller) {
      clearInterval(this.#poller)
      this.#poller = undefined
    }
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
