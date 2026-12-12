import { AuthvoraError, isAuthvoraError, redactMessage } from '../errors.js'
import { featureListReport } from '../features/list.js'
import type { SqliteImplementation } from '../storage/driver.js'
import { createAuthvora, type Authvora } from '../server/authvora.js'

function requireDatabaseUrl(env: NodeJS.ProcessEnv): string {
  const url = env.AUTHVORA_DATABASE_URL?.trim()
  if (!url) throw new AuthvoraError('INVALID_CONFIG', 'AUTHVORA_DATABASE_URL is required.')
  return url
}

function sqliteFrom(env: NodeJS.ProcessEnv): SqliteImplementation | undefined {
  const raw = env.AUTHVORA_SQLITE
  if (!raw) return undefined
  if (raw === 'better-sqlite3' || raw === 'node:sqlite') return raw
  throw new AuthvoraError('INVALID_CONFIG', 'AUTHVORA_SQLITE must be better-sqlite3 or node:sqlite.')
}

function featuresFrom(env: NodeJS.ProcessEnv, flag?: string): string | readonly string[] {
  if (flag !== undefined) return flag
  if (env.AUTHVORA_FEATURES && env.AUTHVORA_FEATURES.trim()) return env.AUTHVORA_FEATURES
  return []
}

function openAuthvora(env: NodeJS.ProcessEnv, featuresFlag?: string): Authvora {
  return createAuthvora({
    storage: { databaseUrl: requireDatabaseUrl(env), sqlite: sqliteFrom(env) },
    features: featuresFrom(env, featuresFlag),
    featureEnv: null,
  })
}

async function withAuth<T>(env: NodeJS.ProcessEnv, featuresFlag: string | undefined, fn: (auth: Authvora) => Promise<T>): Promise<T> {
  const auth = openAuthvora(env, featuresFlag)
  try {
    return await fn(auth)
  } finally {
    await auth.close()
  }
}

export function featuresListCommand(): ReturnType<typeof featureListReport> {
  return featureListReport()
}

export async function migrateCommand(env: NodeJS.ProcessEnv, featuresFlag?: string) {
  return withAuth(env, featuresFlag, (auth) => auth.migrate())
}

export async function migrateStatusCommand(env: NodeJS.ProcessEnv, featuresFlag?: string) {
  return withAuth(env, featuresFlag, (auth) => auth.migrationStatus())
}

export async function doctorCommand(env: NodeJS.ProcessEnv, featuresFlag?: string) {
  return withAuth(env, featuresFlag, (auth) => auth.doctor())
}

export async function webhooksDeliverCommand(env: NodeJS.ProcessEnv, featuresFlag?: string) {
  return withAuth(env, featuresFlag, (auth) => auth.webhooks.deliverDue())
}

export function commandError(error: unknown): { code: string; message: string; details?: Record<string, unknown> } {
  if (isAuthvoraError(error)) {
    return Object.keys(error.details).length > 0
      ? { code: error.code, message: error.message, details: error.details }
      : { code: error.code, message: error.message }
  }
  return { code: 'COMMAND_FAILED', message: redactMessage(error) }
}
