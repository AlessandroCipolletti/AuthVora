import { redactConfig, jwtSecretProblem, type ResolvedConfig } from '../config.js'
import { sanitizeDbError } from '../errors.js'
import { CORE_FEATURE } from '../features/registry.js'
import { factorConfigChecks } from '../factors/checks.js'
import { ARGON2_PACKAGE, ARGON2_PRODUCTION_FLOOR, loadArgon2 } from '../identity/password.js'
import { oauthConfigChecks } from '../oauth/checks.js'
import { readMigrationStatus, readTableNames, baselineSql, expectedBaselineVersion } from '../storage/migrations.js'
import { listCreatedTables } from '../storage/schema.js'
import type { AuthvoraStore } from '../storage/store.js'

export interface DoctorCheck {
  id: string
  ok: boolean
  severity: 'error' | 'warning'
  code: string
  detail: string
}

export interface DoctorReport {
  ok: boolean
  checks: DoctorCheck[]
  missingTables: string[]
  presentTables: string[]
  pending: string[]
  sqliteImplementation: 'better-sqlite3' | 'node:sqlite' | null
  warnings: string[]
  config: Record<string, unknown> | null
}

function eddsaDoctorCheck(config: ResolvedConfig): DoctorCheck {
  if (config.jwt.problem === 'missing') {
    return {
      id: 'jwt-key',
      ok: false,
      severity: config.mode === 'production' ? 'error' : 'warning',
      code: 'JWT_KEY_MISSING',
      detail: 'AUTHVORA_JWT_PRIVATE_KEY is not set.',
    }
  }
  if (config.jwt.problem === 'invalid-private') {
    return {
      id: 'jwt-key',
      ok: false,
      severity: config.mode === 'production' ? 'error' : 'warning',
      code: 'JWT_KEY_INVALID',
      detail: 'AUTHVORA_JWT_PRIVATE_KEY must be a PKCS8 Ed25519 key.',
    }
  }
  if (config.jwt.problem === 'invalid-previous') {
    return {
      id: 'jwt-key',
      ok: false,
      severity: config.mode === 'production' ? 'error' : 'warning',
      code: 'JWT_KEY_INVALID',
      detail: 'AUTHVORA_JWT_PREVIOUS_PUBLIC_KEYS must be Ed25519 public keys.',
    }
  }
  return { id: 'jwt-key', ok: true, severity: 'error', code: 'JWT_KEY_OK', detail: 'EdDSA signing key is available.' }
}

async function argon2DoctorCheck(config: ResolvedConfig): Promise<DoctorCheck> {
  const belowFloor = config.argon2.memoryKib < ARGON2_PRODUCTION_FLOOR.memoryKib
    || config.argon2.timeCost < ARGON2_PRODUCTION_FLOOR.timeCost
    || config.argon2.parallelism < ARGON2_PRODUCTION_FLOOR.parallelism
  if (!belowFloor) {
    try {
      await loadArgon2()
      return { id: 'password-hash', ok: true, severity: 'error', code: 'PASSWORD_HASH_OK', detail: 'Argon2id is available.' }
    } catch {
      return {
        id: 'password-hash',
        ok: false,
        severity: 'error',
        code: 'PASSWORD_HASH_UNAVAILABLE',
        detail: `Optional package "${ARGON2_PACKAGE}" is not installed.`,
      }
    }
  }
  return {
    id: 'password-hash',
    ok: false,
    severity: 'error',
    code: 'PASSWORD_HASH_UNAVAILABLE',
    detail: 'Argon2id memory must be at least 19 MiB and time at least 2.',
  }
}

function mailAdapterChecks(config: ResolvedConfig): DoctorCheck[] {
  const needsMail = config.features.includes('email-verification')
    || config.features.includes('password-reset')
    || config.features.includes('email-change')
    || config.features.includes('email-otp')
    || config.loginMethods.includes('email_otp')
  if (!needsMail) return []
  if (typeof config.hooks.sendMail === 'function') {
    return [{
      id: 'mail-adapter',
      ok: true,
      severity: 'error',
      code: 'MAIL_ADAPTER_READY',
      detail: 'sendMail is configured.',
    }]
  }
  if (config.logAuthEmailsToConsole) {
    return [{
      id: 'mail-adapter',
      ok: false,
      severity: 'warning',
      code: 'MAIL_ADAPTER_CONSOLE',
      detail: 'Auth mail is printed to the console. Pass sendMail before production.',
    }]
  }
  return [{
    id: 'mail-adapter',
    ok: false,
    severity: 'warning',
    code: 'MAIL_ADAPTER_MISSING',
    detail: 'sendMail is not configured. The CLI cannot see a host hook. Pass sendMail to createAuthvora before serving verification, reset, email change, or email OTP.',
  }]
}

function developmentMailChecks(config: ResolvedConfig): DoctorCheck[] {
  const checks: DoctorCheck[] = []
  if (config.logAuthEmailsToConsole) {
    checks.push({
      id: 'auth-email-console',
      ok: false,
      severity: 'warning',
      code: 'AUTH_EMAILS_CONSOLE',
      detail: 'AUTHVORA_LOG_AUTH_EMAILS_TO_CONSOLE is on. Mail bodies are printed. Turn it off before production.',
    })
  }
  if (config.skipEmailVerification) {
    checks.push({
      id: 'skip-email-verification',
      ok: false,
      severity: 'warning',
      code: 'SKIP_EMAIL_VERIFICATION',
      detail: 'AUTHVORA_SKIP_EMAIL_VERIFICATION is on. Turn it off before production.',
    })
  }
  return checks
}

function finish(checks: DoctorCheck[], extra: Omit<DoctorReport, 'ok' | 'checks' | 'warnings'>): DoctorReport {
  return {
    ok: checks.every((check) => check.ok || check.severity === 'warning'),
    checks,
    warnings: checks.filter((check) => check.severity === 'warning' && !check.ok).map((check) => check.code),
    ...extra,
  }
}

export function connectionFailure(config: ResolvedConfig, error: unknown): DoctorReport {
  const sanitized = sanitizeDbError(error)
  return finish(
    [{ id: 'database', ok: false, severity: 'error', code: sanitized.code, detail: sanitized.message }],
    {
      missingTables: [],
      presentTables: [],
      pending: [],
      sqliteImplementation: null,
      config: redactConfig(config),
    },
  )
}

export async function runDoctor(store: AuthvoraStore, config: ResolvedConfig): Promise<DoctorReport> {
  const checks: DoctorCheck[] = []
  const probe = await store.db.get<{ ok: number | string }>('SELECT 1 AS ok')
  if (!probe || Number(probe.ok) !== 1) {
    throw sanitizeDbError(new Error('Database probe failed.'))
  }
  const driverDetail = store.db.sqliteImplementation ? `sqlite (${store.db.sqliteImplementation})` : store.db.dialect
  checks.push({ id: 'database', ok: true, severity: 'error', code: 'DATABASE_REACHABLE', detail: driverDetail })
  if (store.db.sqliteImplementation === 'node:sqlite') {
    checks.push({
      id: 'sqlite-driver',
      ok: false,
      severity: 'warning',
      code: 'SQLITE_DRIVER_FALLBACK',
      detail: 'SQLite is using node:sqlite. Install better-sqlite3 for the preferred driver.',
    })
  }

  const presentTables = await readTableNames(store.db)
  const present = new Set(presentTables)
  const requiredTables = new Set<string>(CORE_FEATURE.tables)
  for (const feature of config.features) {
    if (expectedBaselineVersion(feature) === 0) continue
    for (const table of listCreatedTables(baselineSql(feature, 'sqlite'))) requiredTables.add(table)
  }
  const missingTables = [...requiredTables].filter((table) => !present.has(table))
  const status = await readMigrationStatus(store.db, config.features)
  const migrationsOk = status.migrated && missingTables.length === 0
  const pendingDetail = status.pending.length > 0 ? status.pending.join(', ') : missingTables.join(', ')
  checks.push({
    id: 'migrations',
    ok: migrationsOk,
    severity: 'error',
    code: migrationsOk ? 'MIGRATIONS_APPLIED' : 'MIGRATIONS_PENDING',
    detail: migrationsOk ? 'Core baseline is applied.' : `Pending: ${pendingDetail}`,
  })

  if (config.mode === 'development') checks.push(...developmentMailChecks(config))
  checks.push(...oauthConfigChecks(config))
  checks.push(...factorConfigChecks(config))
  checks.push(...mailAdapterChecks(config))

  if (config.mode !== 'test' && config.features.includes('webhooks')) {
    const problem = jwtSecretProblem(config.webhooks.encryptionKey)
    const severity = config.mode === 'production' ? 'error' as const : 'warning' as const
    if (!problem) {
      checks.push({
        id: 'webhook-key',
        ok: true,
        severity: 'error',
        code: 'WEBHOOK_KEY_OK',
        detail: 'AUTHVORA_WEBHOOK_ENCRYPTION_KEY is set.',
      })
    } else {
      checks.push({
        id: 'webhook-key',
        ok: false,
        severity,
        code: problem === 'missing' ? 'WEBHOOK_KEY_MISSING' : 'WEBHOOK_KEY_WEAK',
        detail: problem === 'missing'
          ? 'AUTHVORA_WEBHOOK_ENCRYPTION_KEY is not set.'
          : 'AUTHVORA_WEBHOOK_ENCRYPTION_KEY is too short or too easy to guess.',
      })
    }
  }

  if (config.mode !== 'test' && config.features.includes('mcp-oauth') && !config.mcp.publicBaseUrl) {
    checks.push({
      id: 'mcp-public-base',
      ok: false,
      severity: 'warning',
      code: 'MCP_PUBLIC_BASE_MISSING',
      detail: 'mcp-oauth is on without AUTHVORA_MCP_PUBLIC_BASE_URL. Discovery uses the request origin.',
    })
  }

  if (config.mode !== 'test' && !config.features.includes('login-abuse-protection')) {
    checks.push({
      id: 'login-abuse',
      ok: false,
      severity: 'warning',
      code: 'LOGIN_ABUSE_DISABLED',
      detail: 'login-abuse-protection is off. Public login, reset, and one-time-code routes have no shared attempt counter.',
    })
  }

  if (config.mode !== 'test' && config.jwt.alg === 'EdDSA') {
    checks.push(eddsaDoctorCheck(config))
  } else if (config.mode !== 'test') {
    const problem = jwtSecretProblem(config.jwtSecret)
    const severity = config.mode === 'production' ? 'error' as const : 'warning' as const
    if (!problem) {
      checks.push({ id: 'jwt-secret', ok: true, severity: 'error', code: 'JWT_SECRET_OK', detail: 'AUTHVORA_JWT_SECRET is set.' })
    } else {
      checks.push({
        id: 'jwt-secret',
        ok: false,
        severity,
        code: problem === 'missing' ? 'JWT_SECRET_MISSING' : 'JWT_SECRET_WEAK',
        detail: problem === 'missing' ? 'AUTHVORA_JWT_SECRET is not set.' : 'AUTHVORA_JWT_SECRET is too short or too easy to guess.',
      })
    }
  }

  if (config.passwordHash === 'argon2id' && config.mode === 'production') {
    checks.push(await argon2DoctorCheck(config))
  }

  return finish(checks, {
    missingTables: [...missingTables],
    presentTables,
    pending: status.pending,
    sqliteImplementation: store.db.sqliteImplementation ?? null,
    config: redactConfig(config),
  })
}
