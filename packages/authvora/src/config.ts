import { AuthvoraError } from './errors.js'
import { resolveConfiguredFeatures } from './features/configured.js'
import { buildEdDsaSigner, hs256Signer, type JwtAlgorithm, type JwtKeyProblem, type JwtSigner } from './identity/jwt.js'
import {
  ARGON2_PRODUCTION_FLOOR,
  ARGON2_TEST_DEFAULT,
  type Argon2Settings,
  type PasswordHashAlgorithm,
  type PasswordPolicy,
} from './identity/password.js'
import type { AuthvoraHooks } from './identity/types.js'
import { publicOAuthConfig, resolveOAuthSettings } from './oauth/settings.js'
import type { OAuthSettingsInput, ResolvedOAuthSettings } from './oauth/types.js'
import {
  isLoginMethod,
  isSecondFactor,
  LOGIN_METHOD_FEATURE,
  SECOND_FACTOR_FEATURE,
  type FeatureId,
  type LoginMethod,
  type SecondFactor,
} from './features/registry.js'
import { assertSupportedDatabaseUrl, isMysqlUrl, isPostgresUrl, isSqliteUrl, type SqliteImplementation } from './storage/driver.js'
import { cleanIssuer, cleanLoginUrl, parseRedirectOrigins, parseScopeList } from './mcp/urls.js'
import { cleanOrigin, cleanRpId, registrableDomain, rpIdMatchesOrigin, type WebAuthnSettings } from './webauthn/rp.js'

export type AuthvoraMode = 'test' | 'development' | 'production'
export type AuthMode = 'bearer' | 'cookie' | 'both'
export type SignupMode = 'open' | 'inviteOnly'
export type CookieSameSite = 'Lax' | 'Strict' | 'None'
export type CookieSecure = boolean | 'auto'
export type TotpPolicy = 'off' | 'optional' | 'required'

export interface CookieSettings {
  accessName: string
  refreshName: string
  domain?: string
  sameSite: CookieSameSite
  secure: CookieSecure
}

export interface EmailVerificationSettings {
  graceHours: number
  resendCooldownSeconds: number
  tokenTtlHours: number
}

export interface PasswordResetSettings {
  ttlSeconds: number
}

export interface EmailChangeSettings {
  ttlHours: number
  resendCooldownSeconds: number
}

export interface LoginAbuseSettings {
  maxFailures: number
  windowMinutes: number
}

export interface McpSettings {
  scopes: readonly string[]
  publicBaseUrl?: string
  loginUrl?: string
  redirectOrigins: readonly string[]
}

export interface WebhookSettings {
  autoDeliver: boolean
  allowLoopback: boolean
  encryptionKey?: string
  pollIntervalMs: number
}

export interface AuthvoraConfigInput {
  storage: { databaseUrl: string; sqlite?: SqliteImplementation }
  features?: string | readonly string[]
  /** Null means the environment was already checked and is absent. Omit to read AUTHVORA_FEATURES when features is omitted. */
  featureEnv?: string | null
  autoMigrate?: boolean
  now?: () => Date
  mode?: AuthvoraMode
  loginMethods?: string | readonly string[]
  secondFactors?: string | readonly string[]
  totpPolicy?: TotpPolicy
  /** When set, replaces OAuth environment variables. Omit it to read them. */
  oauth?: OAuthSettingsInput
  jwtSecret?: string
  /** `HS256` is the default. `EdDSA` signs with an Ed25519 private key. */
  jwtAlg?: 'HS256' | 'EdDSA'
  /** PKCS8 Ed25519 PEM. Required when `jwtAlg` is `EdDSA`. */
  jwtPrivateKey?: string
  /** Header `kid`. Omitted values are derived from the public key. */
  jwtKeyId?: string
  /** Public PEM keys that still verify and do not sign. */
  jwtPreviousPublicKeys?: string | readonly string[]
  authMode?: AuthMode
  signupMode?: SignupMode
  requireAcceptedTerms?: boolean
  accessTtlSeconds?: number
  refreshTtlSeconds?: number
  bcryptCost?: number
  passwordHistoryLimit?: number
  /** `bcrypt` is the default. `argon2id` applies to new hashes. Verification follows the stored prefix. */
  passwordHash?: 'bcrypt' | 'argon2id'
  argon2?: {
    memoryKib?: number
    timeCost?: number
    parallelism?: number
  }
  passwordPolicy?: PasswordPolicy
  cookies?: {
    accessName?: string
    refreshName?: string
    domain?: string
    sameSite?: CookieSameSite
    secure?: CookieSecure
  }
  hooks?: AuthvoraHooks
  emailVerification?: {
    graceHours?: number
    resendCooldownSeconds?: number
    tokenTtlHours?: number
  }
  passwordReset?: {
    ttlSeconds?: number
  }
  emailChange?: {
    ttlHours?: number
    resendCooldownSeconds?: number
  }
  loginAbuse?: {
    maxFailures?: number
    windowMinutes?: number
  }
  skipEmailVerification?: boolean
  logAuthEmailsToConsole?: boolean
  /** When set, replaces WebAuthn environment variables. Omit it to read them. */
  webauthn?: {
    rpId?: string
    origin?: string
    publicBaseUrl?: string
  }
  totpPepper?: string
  emailOtpAllowSignup?: boolean
  /** When tenancy is enabled, signup creates a personal tenant unless this is false. Default true. */
  createPersonalTenantOnSignup?: boolean
  /** When set, replaces MCP OAuth environment variables. Omit it to read them. */
  mcp?: {
    scopes?: string | readonly string[]
    publicBaseUrl?: string
    loginUrl?: string
    redirectOrigins?: string | readonly string[]
  }
  /** When set, replaces webhook environment variables. Omit it to read them. */
  webhooks?: {
    autoDeliver?: boolean
    allowLoopback?: boolean
    encryptionKey?: string
    pollIntervalMs?: number
  }
  /**
   * Host servers must leave this unset so email verification and password reset require sendMail.
   * The CLI sets it false because sendMail lives in the host process, not in the environment.
   */
  requireMailAdapter?: boolean
}

export interface ResolvedJwt {
  alg: JwtAlgorithm
  kid: string | null
  signer: JwtSigner
  problem: JwtKeyProblem | null
}

export interface ResolvedConfig {
  databaseUrl: string
  sqliteDriver?: SqliteImplementation
  features: readonly FeatureId[]
  autoMigrate: boolean
  now: () => Date
  mode: AuthvoraMode
  loginMethods: readonly LoginMethod[]
  secondFactors: readonly SecondFactor[]
  totpPolicy: TotpPolicy
  oauth: ResolvedOAuthSettings
  jwtSecret?: string
  jwt: ResolvedJwt
  authMode: AuthMode
  signupMode: SignupMode
  requireAcceptedTerms: boolean
  accessTtlSeconds: number
  refreshTtlSeconds: number
  bcryptCost: number
  passwordHistoryLimit: number
  passwordHash: PasswordHashAlgorithm
  argon2: Argon2Settings
  passwordPolicy?: PasswordPolicy
  cookies: CookieSettings
  hooks: AuthvoraHooks
  emailVerification: EmailVerificationSettings
  passwordReset: PasswordResetSettings
  emailChange: EmailChangeSettings
  loginAbuse: LoginAbuseSettings
  skipEmailVerification: boolean
  logAuthEmailsToConsole: boolean
  webauthn: WebAuthnSettings
  totpPepper?: string
  emailOtpAllowSignup: boolean
  createPersonalTenantOnSignup: boolean
  mcp: McpSettings
  webhooks: WebhookSettings
}

const WEAK_SECRETS = new Set([
  'secret',
  'password',
  'changeme',
  'authvora',
  'test',
  'jwt',
  'change-me',
  'replace-with-at-least-32-random-characters',
])

function tokens(value: string | readonly string[]): string[] {
  return (typeof value === 'string' ? value.split(',') : [...value]).map((token) => token.trim()).filter((token) => token.length > 0)
}

function resolveMode(input: AuthvoraConfigInput, env: NodeJS.ProcessEnv): AuthvoraMode {
  if (input.mode) return input.mode
  const raw = env.AUTHVORA_MODE ?? env.NODE_ENV
  if (raw === 'production' || raw === 'test' || raw === 'development') return raw
  return 'development'
}

function resolveLoginMethods(input: AuthvoraConfigInput, env: NodeJS.ProcessEnv): LoginMethod[] {
  const raw = input.loginMethods !== undefined ? input.loginMethods : env.AUTHVORA_LOGIN_METHODS
  if (raw === undefined || (typeof raw === 'string' && raw.trim() === '')) return ['password']
  const methods: LoginMethod[] = []
  for (const token of tokens(raw)) {
    if (!isLoginMethod(token)) {
      throw new AuthvoraError('INVALID_CONFIG', `Unknown login method ${token}.`)
    }
    if (!methods.includes(token)) methods.push(token)
  }
  return methods.length > 0 ? methods : ['password']
}

function resolveSecondFactors(input: AuthvoraConfigInput, env: NodeJS.ProcessEnv): SecondFactor[] {
  const raw = input.secondFactors !== undefined ? input.secondFactors : env.AUTHVORA_SECOND_FACTORS
  if (raw === undefined || (typeof raw === 'string' && raw.trim() === '')) return []
  const factors: SecondFactor[] = []
  for (const token of tokens(raw)) {
    if (!isSecondFactor(token)) {
      throw new AuthvoraError('INVALID_CONFIG', `Unknown second factor ${token}.`)
    }
    if (!factors.includes(token)) factors.push(token)
  }
  return factors
}

function assertMethodFeatures(methods: readonly LoginMethod[], factors: readonly SecondFactor[], features: readonly FeatureId[]): void {
  const enabled = new Set(features)
  for (const method of methods) {
    const feature = LOGIN_METHOD_FEATURE[method]
    if (feature !== 'core' && !enabled.has(feature)) {
      throw new AuthvoraError('LOGIN_METHOD_FEATURE_DISABLED', `Login method ${method} requires feature ${feature}.`, { method, feature })
    }
  }
  for (const factor of factors) {
    const feature = SECOND_FACTOR_FEATURE[factor]
    if (!enabled.has(feature)) {
      throw new AuthvoraError('LOGIN_METHOD_FEATURE_DISABLED', `Second factor ${factor} requires feature ${feature}.`, { method: factor, feature })
    }
  }
}

export function requireJwtSigner(config: ResolvedConfig): JwtSigner {
  if (config.jwt.alg === 'EdDSA') {
    if (config.jwt.problem === 'missing') throw new AuthvoraError('JWT_KEY_MISSING', 'AUTHVORA_JWT_PRIVATE_KEY is required.')
    if (config.jwt.problem === 'invalid-private') {
      throw new AuthvoraError('JWT_KEY_INVALID', 'AUTHVORA_JWT_PRIVATE_KEY must be a PKCS8 Ed25519 key.')
    }
    if (config.jwt.problem === 'invalid-previous') {
      throw new AuthvoraError('JWT_KEY_INVALID', 'AUTHVORA_JWT_PREVIOUS_PUBLIC_KEYS must be Ed25519 public keys.')
    }
    return config.jwt.signer
  }
  const problem = jwtSecretProblem(config.jwtSecret)
  if (problem && (config.mode !== 'test' || problem === 'missing')) {
    throw new AuthvoraError(
      problem === 'weak' ? 'JWT_SECRET_WEAK' : 'JWT_SECRET_MISSING',
      problem === 'weak' ? 'AUTHVORA_JWT_SECRET is too short or too easy to guess.' : 'AUTHVORA_JWT_SECRET is required.',
    )
  }
  if (!config.jwt.signer.secret) throw new AuthvoraError('JWT_SECRET_MISSING', 'AUTHVORA_JWT_SECRET is required.')
  return config.jwt.signer
}

function resolveJwt(input: AuthvoraConfigInput, env: NodeJS.ProcessEnv, jwtSecret: string | undefined): ResolvedJwt {
  const rawAlg = input.jwtAlg !== undefined ? input.jwtAlg : env.AUTHVORA_JWT_ALG?.trim()
  const alg = rawAlg === undefined || rawAlg === '' ? 'HS256' : rawAlg
  if (alg !== 'HS256' && alg !== 'EdDSA') throw new AuthvoraError('INVALID_CONFIG', 'jwtAlg must be HS256 or EdDSA.')
  const privateKey = input.jwtPrivateKey !== undefined ? input.jwtPrivateKey : env.AUTHVORA_JWT_PRIVATE_KEY
  const keyId = input.jwtKeyId !== undefined ? input.jwtKeyId : env.AUTHVORA_JWT_KEY_ID
  const previousSource = input.jwtPreviousPublicKeys !== undefined ? input.jwtPreviousPublicKeys : env.AUTHVORA_JWT_PREVIOUS_PUBLIC_KEYS
  const previousPems = pemList(previousSource)
  const hasPrivate = Boolean(privateKey && privateKey.trim())
  const hasSecret = Boolean(jwtSecret && jwtSecret.trim())
  if (alg === 'HS256' && (hasPrivate || previousPems.length > 0)) {
    throw new AuthvoraError('INVALID_CONFIG', 'An Ed25519 key cannot be set while jwtAlg is HS256.')
  }
  if (alg === 'EdDSA' && hasSecret) {
    throw new AuthvoraError('INVALID_CONFIG', 'AUTHVORA_JWT_SECRET cannot be set while jwtAlg is EdDSA.')
  }
  if (alg === 'HS256') {
    return { alg, kid: null, signer: hs256Signer(hasSecret ? jwtSecret!.trim() : null), problem: null }
  }
  const built = buildEdDsaSigner({ privateKeyPem: privateKey, keyId, previousPems })
  return { alg, kid: built.signer.kid, signer: built.signer, problem: built.problem }
}

function pemList(value: string | readonly string[] | undefined): string[] {
  if (value === undefined) return []
  const raw = typeof value === 'string' ? value.split(',') : [...value]
  return raw.map((item) => item.trim()).filter((item) => item.length > 0)
}

export function jwtSecretProblem(secret: string | undefined): 'missing' | 'weak' | null {
  if (!secret || secret.trim() === '') return 'missing'
  const value = secret.trim()
  const normalized = value.toLowerCase()
  if (value.length < 32 || WEAK_SECRETS.has(normalized) || normalized.includes('replace-with') || new Set(value).size < 8) return 'weak'
  return null
}

export function redactDatabaseUrl(databaseUrl: string): string {
  if (isPostgresUrl(databaseUrl) || isMysqlUrl(databaseUrl)) return 'redacted'
  if (databaseUrl.includes('@') || /(?:^|[?&#])(?:password|pwd|secret)=/i.test(databaseUrl)) return 'redacted'
  if (isSqliteUrl(databaseUrl)) return databaseUrl
  return 'redacted'
}

export function redactConfig(config: ResolvedConfig): Record<string, unknown> {
  return {
    databaseUrl: redactDatabaseUrl(config.databaseUrl),
    sqliteDriver: config.sqliteDriver ?? null,
    features: [...config.features],
    autoMigrate: config.autoMigrate,
    mode: config.mode,
    loginMethods: [...config.loginMethods],
    secondFactors: [...config.secondFactors],
    totpPolicy: config.totpPolicy,
    oauth: publicOAuthConfig(config.oauth),
    hasJwtSecret: Boolean(config.jwtSecret),
    jwtAlg: config.jwt.alg,
    jwtKid: config.jwt.kid,
    authMode: config.authMode,
    signupMode: config.signupMode,
    requireAcceptedTerms: config.requireAcceptedTerms,
    accessTtlSeconds: config.accessTtlSeconds,
    refreshTtlSeconds: config.refreshTtlSeconds,
    bcryptCost: config.bcryptCost,
    passwordHash: config.passwordHash,
    argon2MemoryKib: config.argon2.memoryKib,
    argon2TimeCost: config.argon2.timeCost,
    argon2Parallelism: config.argon2.parallelism,
    passwordHistoryLimit: config.passwordHistoryLimit,
    cookieAccessName: config.cookies.accessName,
    cookieRefreshName: config.cookies.refreshName,
    cookieSameSite: config.cookies.sameSite,
    cookieSecure: config.cookies.secure,
    cookieDomain: config.cookies.domain ?? null,
    hasSendMail: Boolean(config.hooks.sendMail),
    skipEmailVerification: config.skipEmailVerification,
    logAuthEmailsToConsole: config.logAuthEmailsToConsole,
    webauthnRpId: config.webauthn.rpId ?? null,
    webauthnOrigin: config.webauthn.origin ?? null,
    webauthnDerived: config.webauthn.derived,
    hasTotpPepper: Boolean(config.totpPepper),
    emailOtpAllowSignup: config.emailOtpAllowSignup,
    createPersonalTenantOnSignup: config.createPersonalTenantOnSignup,
    emailVerificationGraceHours: config.emailVerification.graceHours,
    emailVerificationResendCooldownSeconds: config.emailVerification.resendCooldownSeconds,
    emailVerificationTokenTtlHours: config.emailVerification.tokenTtlHours,
    passwordResetTtlSeconds: config.passwordReset.ttlSeconds,
    loginAbuseMaxFailures: config.loginAbuse.maxFailures,
    loginAbuseWindowMinutes: config.loginAbuse.windowMinutes,
    hasCaptchaVerify: typeof config.hooks.captchaVerify === 'function',
    mcpScopes: [...config.mcp.scopes],
    mcpPublicBaseUrl: config.mcp.publicBaseUrl ?? null,
    mcpLoginUrl: config.mcp.loginUrl ?? null,
    mcpRedirectOrigins: [...config.mcp.redirectOrigins],
    webhooksAutoDeliver: config.webhooks.autoDeliver,
    webhooksAllowLoopback: config.webhooks.allowLoopback,
    hasWebhookEncryptionKey: Boolean(config.webhooks.encryptionKey),
    webhooksPollIntervalMs: config.webhooks.pollIntervalMs,
  }
}

export function resolveConfig(input: AuthvoraConfigInput, env: NodeJS.ProcessEnv = process.env): ResolvedConfig {
  const databaseUrl = input.storage?.databaseUrl?.trim()
  if (!databaseUrl) throw new AuthvoraError('INVALID_CONFIG', 'storage.databaseUrl is required.')
  assertSupportedDatabaseUrl(databaseUrl)
  if (input.storage.sqlite && input.storage.sqlite !== 'better-sqlite3' && input.storage.sqlite !== 'node:sqlite') {
    throw new AuthvoraError('INVALID_CONFIG', 'storage.sqlite must be better-sqlite3 or node:sqlite.')
  }
  const features = resolveConfiguredFeatures({
    features: input.features,
    featureEnv: input.featureEnv,
    envValue: env.AUTHVORA_FEATURES ?? null,
  })
  const loginMethods = resolveLoginMethods(input, env)
  const secondFactors = resolveSecondFactors(input, env)
  assertMethodFeatures(loginMethods, secondFactors, features)
  const totpPolicy = resolveTotpPolicy(input, env, features)
  const oauth = resolveOAuthSettings(input.oauth, env)
  const jwtSecret = input.jwtSecret !== undefined ? input.jwtSecret : env.AUTHVORA_JWT_SECRET
  const jwt = resolveJwt(input, env, jwtSecret)
  const mode = resolveMode(input, env)
  if (mode === 'production' && oauth.transport) {
    throw new AuthvoraError('INVALID_CONFIG', 'An OAuth transport override is not allowed in production.')
  }
  const accessTtlSeconds = resolveInt(input.accessTtlSeconds, env.AUTHVORA_ACCESS_TTL_SECONDS, 3600, 60, 86_400, 'access TTL')
  const refreshTtlSeconds = resolveInt(input.refreshTtlSeconds, env.AUTHVORA_REFRESH_TTL_SECONDS, 7 * 24 * 60 * 60, 120, 90 * 86_400, 'refresh TTL')
  if (refreshTtlSeconds <= accessTtlSeconds) {
    throw new AuthvoraError('INVALID_CONFIG', 'Refresh TTL must be longer than access TTL.')
  }
  const bcryptCost = resolveInt(input.bcryptCost, env.AUTHVORA_BCRYPT_COST, 12, 4, 31, 'bcrypt cost')
  if (bcryptCost < 12 && mode !== 'test') {
    throw new AuthvoraError('INVALID_CONFIG', 'bcrypt cost must be at least 12 outside test mode.')
  }
  const cookies = resolveCookies(input, env)
  const emailVerification: EmailVerificationSettings = {
    graceHours: resolveInt(input.emailVerification?.graceHours, undefined, 24, 1, 8760, 'email verification grace hours'),
    resendCooldownSeconds: resolveInt(
      input.emailVerification?.resendCooldownSeconds,
      undefined,
      60,
      1,
      86_400,
      'email verification resend cooldown',
    ),
    tokenTtlHours: resolveInt(input.emailVerification?.tokenTtlHours, undefined, 24, 1, 168, 'email verification token TTL'),
  }
  const passwordReset: PasswordResetSettings = {
    ttlSeconds: resolveInt(input.passwordReset?.ttlSeconds, undefined, 3600, 60, 604_800, 'password reset TTL'),
  }
  const emailChange: EmailChangeSettings = {
    ttlHours: resolveInt(input.emailChange?.ttlHours, undefined, 24, 1, 168, 'email change TTL'),
    resendCooldownSeconds: resolveInt(
      input.emailChange?.resendCooldownSeconds,
      undefined,
      60,
      1,
      86_400,
      'email change resend cooldown',
    ),
  }
  const loginAbuse: LoginAbuseSettings = {
    maxFailures: resolveInt(
      input.loginAbuse?.maxFailures,
      env.AUTHVORA_LOGIN_ABUSE_MAX_FAILURES,
      10,
      1,
      100,
      'login abuse max failures',
    ),
    windowMinutes: resolveInt(
      input.loginAbuse?.windowMinutes,
      env.AUTHVORA_LOGIN_ABUSE_WINDOW_MINUTES,
      15,
      1,
      1440,
      'login abuse window minutes',
    ),
  }
  const skipEmailVerification = resolveBool(input.skipEmailVerification, env.AUTHVORA_SKIP_EMAIL_VERIFICATION, false, 'AUTHVORA_SKIP_EMAIL_VERIFICATION')
  const logAuthEmailsToConsole = resolveBool(
    input.logAuthEmailsToConsole,
    env.AUTHVORA_LOG_AUTH_EMAILS_TO_CONSOLE,
    false,
    'AUTHVORA_LOG_AUTH_EMAILS_TO_CONSOLE',
  )
  if (mode === 'production' && skipEmailVerification) {
    throw new AuthvoraError('INVALID_CONFIG', 'AUTHVORA_SKIP_EMAIL_VERIFICATION is not allowed in production.')
  }
  if (mode === 'production' && logAuthEmailsToConsole) {
    throw new AuthvoraError('INVALID_CONFIG', 'AUTHVORA_LOG_AUTH_EMAILS_TO_CONSOLE is not allowed in production.')
  }
  const hooks = input.hooks ?? {}
  const webauthn = resolveWebAuthn(input, env, mode)
  const totpPepper = cleanSecret(input.totpPepper !== undefined ? input.totpPepper : env.AUTHVORA_TOTP_PEPPER)
  const emailOtpAllowSignup = resolveBool(input.emailOtpAllowSignup, env.AUTHVORA_EMAIL_OTP_ALLOW_SIGNUP, false, 'AUTHVORA_EMAIL_OTP_ALLOW_SIGNUP')
  const createPersonalTenantOnSignup = input.createPersonalTenantOnSignup !== false
  const mcp = resolveMcp(input, env)
  const webhooks = resolveWebhooks(input, env, features, mode)
  const needsVerificationMail = features.includes('email-verification') && !skipEmailVerification && !logAuthEmailsToConsole
  const needsResetMail = features.includes('password-reset') && !logAuthEmailsToConsole
  const needsChangeMail = features.includes('email-change') && !logAuthEmailsToConsole
  if (input.requireMailAdapter !== false && (needsVerificationMail || needsResetMail || needsChangeMail) && typeof hooks.sendMail !== 'function') {
    throw new AuthvoraError('INVALID_CONFIG', 'sendMail is required when email verification, password reset, or email change is enabled.')
  }
  return {
    databaseUrl,
    sqliteDriver: input.storage.sqlite,
    features,
    autoMigrate: input.autoMigrate === true,
    now: input.now ?? (() => new Date()),
    mode,
    loginMethods,
    secondFactors,
    totpPolicy,
    oauth,
    jwtSecret: jwt.alg === 'HS256' && jwtSecret && jwtSecret.length > 0 ? jwtSecret : undefined,
    jwt,
    authMode: resolveEnum(input.authMode, env.AUTHVORA_AUTH_MODE, ['bearer', 'cookie', 'both'] as const, 'bearer', 'auth mode'),
    signupMode: resolveEnum(input.signupMode, env.AUTHVORA_SIGNUP_MODE, ['open', 'inviteOnly'] as const, 'open', 'signup mode'),
    requireAcceptedTerms: resolveBool(input.requireAcceptedTerms, env.AUTHVORA_REQUIRE_ACCEPTED_TERMS, true, 'AUTHVORA_REQUIRE_ACCEPTED_TERMS'),
    accessTtlSeconds,
    refreshTtlSeconds,
    bcryptCost,
    passwordHistoryLimit: resolveInt(input.passwordHistoryLimit, env.AUTHVORA_PASSWORD_HISTORY_LIMIT, 5, 0, 20, 'password history limit'),
    ...resolvePasswordHash(input, env, mode),
    passwordPolicy: input.passwordPolicy,
    cookies,
    hooks,
    emailVerification,
    passwordReset,
    emailChange,
    loginAbuse,
    skipEmailVerification,
    logAuthEmailsToConsole,
    webauthn,
    totpPepper,
    emailOtpAllowSignup,
    createPersonalTenantOnSignup,
    mcp,
    webhooks,
  }
}

function resolveWebhooks(input: AuthvoraConfigInput, env: NodeJS.ProcessEnv, features: readonly string[], mode: AuthvoraMode): WebhookSettings {
  const explicit = input.webhooks !== undefined
  const enabled = features.includes('webhooks')
  const encryptionKey = cleanSecret(explicit ? input.webhooks?.encryptionKey : env.AUTHVORA_WEBHOOK_ENCRYPTION_KEY)
  const pollIntervalMs = resolveInt(input.webhooks?.pollIntervalMs, undefined, 5000, 200, 300_000, 'webhook poll interval')
  let allowLoopback = false
  if (explicit || enabled) {
    allowLoopback = resolveBool(
      input.webhooks?.allowLoopback,
      explicit ? undefined : env.AUTHVORA_WEBHOOKS_ALLOW_LOOPBACK,
      false,
      'AUTHVORA_WEBHOOKS_ALLOW_LOOPBACK',
    )
  }
  if (allowLoopback && enabled && mode === 'production') {
    throw new AuthvoraError('INVALID_CONFIG', 'AUTHVORA_WEBHOOKS_ALLOW_LOOPBACK is not allowed in production.')
  }
  return {
    autoDeliver: input.webhooks?.autoDeliver === true,
    allowLoopback,
    encryptionKey,
    pollIntervalMs,
  }
}

function resolveMcp(input: AuthvoraConfigInput, env: NodeJS.ProcessEnv): McpSettings {
  if (input.mcp) {
    return {
      scopes: parseScopeList(input.mcp.scopes, 'INVALID_CONFIG'),
      publicBaseUrl: cleanIssuer(input.mcp.publicBaseUrl),
      loginUrl: cleanLoginUrl(input.mcp.loginUrl),
      redirectOrigins: parseRedirectOrigins(input.mcp.redirectOrigins),
    }
  }
  return {
    scopes: parseScopeList(env.AUTHVORA_MCP_SCOPES, 'INVALID_CONFIG'),
    publicBaseUrl: cleanIssuer(env.AUTHVORA_MCP_PUBLIC_BASE_URL),
    loginUrl: cleanLoginUrl(env.AUTHVORA_MCP_LOGIN_URL),
    redirectOrigins: parseRedirectOrigins(env.AUTHVORA_MCP_REDIRECT_ORIGINS),
  }
}

function resolveTotpPolicy(input: AuthvoraConfigInput, env: NodeJS.ProcessEnv, features: readonly string[]): TotpPolicy {
  const raw = input.totpPolicy !== undefined ? input.totpPolicy : env.AUTHVORA_TOTP_POLICY?.trim()
  if (raw === undefined || raw === '') return features.includes('totp') ? 'optional' : 'off'
  if (raw === 'off' || raw === 'optional' || raw === 'required') return raw
  throw new AuthvoraError('INVALID_CONFIG', `Unknown TOTP policy ${raw}.`)
}

function resolveWebAuthn(input: AuthvoraConfigInput, env: NodeJS.ProcessEnv, mode: AuthvoraMode): WebAuthnSettings {
  const source = input.webauthn ?? {
    rpId: env.AUTHVORA_WEBAUTHN_RP_ID,
    origin: env.AUTHVORA_WEBAUTHN_ORIGIN,
    publicBaseUrl: env.AUTHVORA_PUBLIC_BASE_URL,
  }
  let rpId = cleanRpId(source.rpId)
  let origin = cleanOrigin(source.origin, 'WebAuthn origin')
  const publicBaseUrl = cleanOrigin(source.publicBaseUrl, 'Public base URL')
  let derived = false
  if ((!rpId || !origin) && publicBaseUrl) {
    derived = true
    if (!origin) origin = publicBaseUrl
    if (!rpId) rpId = registrableDomain(new URL(origin).hostname)
  }
  if (rpId && origin && !rpIdMatchesOrigin(rpId, origin) && mode === 'production') {
    throw new AuthvoraError('INVALID_CONFIG', 'WebAuthn RP ID must be a registrable suffix of the origin host.')
  }
  return { rpId, origin, publicBaseUrl, derived }
}

function cleanSecret(value: string | undefined): string | undefined {
  if (value === undefined) return undefined
  const trimmed = value.trim()
  return trimmed.length > 0 ? trimmed : undefined
}

function resolveEnum<T extends string>(input: T | undefined, envValue: string | undefined, allowed: readonly T[], fallback: T, label: string): T {
  const raw = input !== undefined ? input : envValue?.trim()
  if (raw === undefined || raw === '') return fallback
  if ((allowed as readonly string[]).includes(raw)) return raw as T
  throw new AuthvoraError('INVALID_CONFIG', `Unknown ${label} ${raw}.`)
}

function resolveBool(input: boolean | undefined, envValue: string | undefined, fallback: boolean, label: string): boolean {
  if (typeof input === 'boolean') return input
  if (envValue === undefined || envValue.trim() === '') return fallback
  if (envValue.trim() === 'true') return true
  if (envValue.trim() === 'false') return false
  throw new AuthvoraError('INVALID_CONFIG', `${label} must be true or false.`)
}

function resolvePasswordHash(
  input: AuthvoraConfigInput,
  env: NodeJS.ProcessEnv,
  mode: AuthvoraMode,
): { passwordHash: PasswordHashAlgorithm; argon2: Argon2Settings } {
  const raw = input.passwordHash !== undefined ? input.passwordHash : env.AUTHVORA_PASSWORD_HASH?.trim()
  const passwordHash = raw === undefined || raw === '' ? 'bcrypt' : raw
  if (passwordHash !== 'bcrypt' && passwordHash !== 'argon2id') {
    throw new AuthvoraError('INVALID_CONFIG', 'passwordHash must be bcrypt or argon2id.')
  }
  const defaults = mode === 'test' ? ARGON2_TEST_DEFAULT : ARGON2_PRODUCTION_FLOOR
  const argon2: Argon2Settings = {
    memoryKib: resolveInt(input.argon2?.memoryKib, undefined, defaults.memoryKib, 8, 1_048_576, 'Argon2 memory'),
    timeCost: resolveInt(input.argon2?.timeCost, undefined, defaults.timeCost, 1, 100, 'Argon2 time'),
    parallelism: resolveInt(input.argon2?.parallelism, undefined, defaults.parallelism, 1, 16, 'Argon2 parallelism'),
  }
  if (mode !== 'test' && passwordHash === 'argon2id') {
    if (argon2.memoryKib < ARGON2_PRODUCTION_FLOOR.memoryKib || argon2.timeCost < ARGON2_PRODUCTION_FLOOR.timeCost || argon2.parallelism < ARGON2_PRODUCTION_FLOOR.parallelism) {
      throw new AuthvoraError('INVALID_CONFIG', 'Argon2id memory must be at least 19 MiB and time at least 2 outside test mode.')
    }
  }
  return { passwordHash, argon2 }
}

function resolveInt(input: number | undefined, envValue: string | undefined, fallback: number, min: number, max: number, label: string): number {
  const raw = input !== undefined ? input : envValue !== undefined && envValue.trim() !== '' ? Number(envValue.trim()) : fallback
  if (!Number.isInteger(raw) || raw < min || raw > max) {
    throw new AuthvoraError('INVALID_CONFIG', `${label} must be an integer from ${min} to ${max}.`)
  }
  return raw
}

function resolveCookies(input: AuthvoraConfigInput, env: NodeJS.ProcessEnv): CookieSettings {
  const accessName = cookieName(input.cookies?.accessName ?? env.AUTHVORA_COOKIE_ACCESS_NAME, 'authvora_access', 'access cookie name')
  const refreshName = cookieName(input.cookies?.refreshName ?? env.AUTHVORA_COOKIE_REFRESH_NAME, 'authvora_refresh', 'refresh cookie name')
  if (accessName === refreshName) throw new AuthvoraError('INVALID_CONFIG', 'Access and refresh cookie names must differ.')
  const sameSite = resolveEnum(input.cookies?.sameSite, env.AUTHVORA_COOKIE_SAMESITE, ['Lax', 'Strict', 'None'] as const, 'Lax', 'cookie SameSite')
  const secure = resolveSecure(input.cookies?.secure, env.AUTHVORA_COOKIE_SECURE)
  if (sameSite === 'None' && secure === false) {
    throw new AuthvoraError('INVALID_CONFIG', 'SameSite=None requires a Secure cookie.')
  }
  const domainRaw = input.cookies?.domain ?? env.AUTHVORA_COOKIE_DOMAIN
  let domain: string | undefined
  if (domainRaw !== undefined && domainRaw.trim() !== '') {
    domain = domainRaw.trim()
    if (!/^[A-Za-z0-9.-]+$/.test(domain) || domain.length > 253) {
      throw new AuthvoraError('INVALID_CONFIG', 'Cookie domain is invalid.')
    }
  }
  return { accessName, refreshName, sameSite, secure, domain }
}

function cookieName(value: string | undefined, fallback: string, label: string): string {
  const name = value === undefined || value.trim() === '' ? fallback : value.trim()
  if (!/^[A-Za-z0-9_-]{1,64}$/.test(name)) throw new AuthvoraError('INVALID_CONFIG', `${label} must be a short token.`)
  return name
}

function resolveSecure(input: CookieSecure | undefined, envValue: string | undefined): CookieSecure {
  if (typeof input === 'boolean' || input === 'auto') return input
  if (envValue === undefined || envValue.trim() === '') return 'auto'
  const raw = envValue.trim()
  if (raw === 'true') return true
  if (raw === 'false') return false
  if (raw === 'auto') return 'auto'
  throw new AuthvoraError('INVALID_CONFIG', 'AUTHVORA_COOKIE_SECURE must be true, false, or auto.')
}
