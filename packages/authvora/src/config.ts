import { AuthvoraError } from './errors.js'
import { resolveConfiguredFeatures } from './features/configured.js'
import {
  isLoginMethod,
  isSecondFactor,
  LOGIN_METHOD_FEATURE,
  SECOND_FACTOR_FEATURE,
  type FeatureId,
  type LoginMethod,
  type SecondFactor,
} from './features/registry.js'
import { assertSupportedDatabaseUrl, isSqliteUrl, type SqliteImplementation } from './storage/driver.js'

export type AuthvoraMode = 'test' | 'development' | 'production'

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
  jwtSecret?: string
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
  jwtSecret?: string
}

const WEAK_SECRETS = new Set(['secret', 'password', 'changeme', 'authvora', 'test', 'jwt', 'change-me'])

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

export function jwtSecretProblem(secret: string | undefined): 'missing' | 'weak' | null {
  if (!secret || secret.trim() === '') return 'missing'
  const value = secret.trim()
  if (value.length < 32 || WEAK_SECRETS.has(value.toLowerCase()) || new Set(value).size < 8) return 'weak'
  return null
}

export function redactDatabaseUrl(databaseUrl: string): string {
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
    hasJwtSecret: Boolean(config.jwtSecret),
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
  const jwtSecret = input.jwtSecret !== undefined ? input.jwtSecret : env.AUTHVORA_JWT_SECRET
  return {
    databaseUrl,
    sqliteDriver: input.storage.sqlite,
    features,
    autoMigrate: input.autoMigrate === true,
    now: input.now ?? (() => new Date()),
    mode: resolveMode(input, env),
    loginMethods,
    secondFactors,
    jwtSecret: jwtSecret && jwtSecret.length > 0 ? jwtSecret : undefined,
  }
}
