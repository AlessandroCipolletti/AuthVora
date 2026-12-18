import type { AuthvoraConfigInput } from 'authvora/server'

const BCRYPT_COST = 12

export const BENCH_BCRYPT_COST = BCRYPT_COST

export function benchConfig(): AuthvoraConfigInput {
  return {
    storage: { databaseUrl: 'sqlite::memory:' },
    autoMigrate: true,
    mode: 'production',
    bcryptCost: BCRYPT_COST,
    jwtSecret: 'bench-jwt-secret-with-enough-entropy-0123456789',
    features: [],
    featureEnv: null,
    loginMethods: ['password'],
    secondFactors: [],
    totpPolicy: 'off',
    authMode: 'bearer',
    signupMode: 'open',
    requireAcceptedTerms: true,
    skipEmailVerification: false,
    logAuthEmailsToConsole: false,
    accessTtlSeconds: 3600,
    refreshTtlSeconds: 7 * 24 * 60 * 60,
    oauth: {},
    webauthn: {},
    mcp: {},
    webhooks: {},
  }
}

export function assertBenchShape(config: Record<string, unknown> | null): void {
  if (!config) throw new Error('benchmark doctor config is missing')
  if (config.mode !== 'production') throw new Error(`benchmark mode is ${String(config.mode)}`)
  if (config.bcryptCost !== BCRYPT_COST) throw new Error(`benchmark bcrypt cost is ${String(config.bcryptCost)}`)
  if (!Array.isArray(config.features) || config.features.length !== 0) {
    throw new Error('benchmark features must be empty')
  }
  if (!Array.isArray(config.loginMethods) || config.loginMethods.length !== 1 || config.loginMethods[0] !== 'password') {
    throw new Error('benchmark login methods must be password only')
  }
  if (!Array.isArray(config.secondFactors) || config.secondFactors.length !== 0) {
    throw new Error('benchmark second factors must be empty')
  }
  if (config.skipEmailVerification !== false || config.logAuthEmailsToConsole !== false) {
    throw new Error('benchmark email flags must be off')
  }
}

/** Hide AUTHVORA_* for one run and return a function that restores the previous values. */
export function hideAuthvoraEnv(): () => void {
  const saved = new Map<string, string | undefined>()
  for (const key of Object.keys(process.env)) {
    if (!key.startsWith('AUTHVORA_')) continue
    saved.set(key, process.env[key])
    delete process.env[key]
  }
  return () => {
    for (const key of Object.keys(process.env)) {
      if (key.startsWith('AUTHVORA_') && !saved.has(key)) delete process.env[key]
    }
    for (const [key, value] of saved) {
      if (value === undefined) delete process.env[key]
      else process.env[key] = value
    }
  }
}
