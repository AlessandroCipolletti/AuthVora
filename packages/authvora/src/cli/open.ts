import { AuthvoraError } from '../errors.js'
import type { SqliteImplementation } from '../storage/driver.js'
import { createAuthvora, type Authvora } from '../server/authvora.js'

export function requireDatabaseUrl(env: NodeJS.ProcessEnv): string {
  const url = env.AUTHVORA_DATABASE_URL?.trim()
  if (!url) throw new AuthvoraError('INVALID_CONFIG', 'AUTHVORA_DATABASE_URL is required.')
  return url
}

export function sqliteFrom(env: NodeJS.ProcessEnv): SqliteImplementation | undefined {
  const raw = env.AUTHVORA_SQLITE
  if (!raw) return undefined
  if (raw === 'better-sqlite3' || raw === 'node:sqlite') return raw
  throw new AuthvoraError('INVALID_CONFIG', 'AUTHVORA_SQLITE must be better-sqlite3 or node:sqlite.')
}

export function featuresFrom(env: NodeJS.ProcessEnv, flag?: string): string | readonly string[] {
  if (flag !== undefined) return flag
  if (env.AUTHVORA_FEATURES && env.AUTHVORA_FEATURES.trim()) return env.AUTHVORA_FEATURES
  return []
}

/** Opens AuthVora for a CLI process. sendMail lives in the host server, so the CLI does not require it. */
export function openAuthvora(
  env: NodeJS.ProcessEnv,
  featuresFlag?: string,
  featuresOverride?: string | readonly string[],
): Authvora {
  return createAuthvora({
    storage: { databaseUrl: requireDatabaseUrl(env), sqlite: sqliteFrom(env) },
    features: featuresOverride ?? featuresFrom(env, featuresFlag),
    featureEnv: null,
    requireMailAdapter: false,
  })
}
