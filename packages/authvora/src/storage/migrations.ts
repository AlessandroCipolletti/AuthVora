import { createHash } from 'node:crypto'
import { CORE_FEATURE, FEATURES, FEATURE_IDS, type FeatureId } from '../features/registry.js'
import type { SqlDriver } from './driver.js'
import { authAttemptsSchemaSql, coreSchemaSql, emailChangeSchemaSql, emailOtpSchemaSql, listCreatedTables, mcpOauthSchemaSql, oauthSchemaSql, passkeysSchemaSql, tenancySchemaSql, tenantApiKeysSchemaSql, totpSchemaSql, webhooksSchemaSql } from './schema.js'
import type { AuthvoraStore } from './store.js'
import { isAuthvoraTable, rowText } from './sql.js'

const OAUTH_FEATURES = ['oauth-google', 'oauth-facebook', 'oauth-github', 'oauth-apple'] as const

const BASELINE_VERSIONS: Record<string, number> = {
  core: 1,
  'oauth-google': 1,
  'oauth-facebook': 1,
  'oauth-github': 1,
  'oauth-apple': 1,
  passkeys: 1,
  totp: 1,
  'email-otp': 1,
  tenancy: 1,
  'tenant-api-keys': 1,
  'login-abuse-protection': 1,
  'mcp-oauth': 1,
  webhooks: 1,
  'email-change': 1,
}

const TABLE_BASELINES = ['passkeys', 'totp', 'email-otp', 'tenancy', 'tenant-api-keys', 'login-abuse-protection', 'mcp-oauth', 'webhooks', 'email-change'] as const satisfies readonly FeatureId[]

export interface FeatureMigrationState {
  feature: string
  version: number | null
  applied: boolean
}

export interface FeatureMigrationReport {
  migrated: boolean
  features: FeatureMigrationState[]
  pending: string[]
  changed?: string[]
}

export function expectedBaselineVersion(feature: string): number {
  return BASELINE_VERSIONS[feature] ?? 0
}

export function baselineSql(feature: string, dialect: SqlDriver['dialect']): string {
  if (feature === 'core') return coreSchemaSql(dialect)
  if ((OAUTH_FEATURES as readonly string[]).includes(feature)) return oauthSchemaSql(dialect)
  if (feature === 'passkeys') return passkeysSchemaSql(dialect)
  if (feature === 'totp') return totpSchemaSql(dialect)
  if (feature === 'email-otp') return emailOtpSchemaSql(dialect)
  if (feature === 'tenancy') return tenancySchemaSql(dialect)
  if (feature === 'tenant-api-keys') return tenantApiKeysSchemaSql(dialect)
  if (feature === 'login-abuse-protection') return authAttemptsSchemaSql(dialect)
  if (feature === 'mcp-oauth') return mcpOauthSchemaSql(dialect)
  if (feature === 'webhooks') return webhooksSchemaSql(dialect)
  if (feature === 'email-change') return emailChangeSchemaSql(dialect)
  return ''
}

function assertBaselines(): void {
  const created = listCreatedTables(coreSchemaSql('sqlite'))
  const expected = [...CORE_FEATURE.tables]
  if (created.join('\n') !== expected.join('\n')) {
    throw new Error(`Core SQL tables do not match the registry.\nSQL: ${created.join(', ')}\nRegistry: ${expected.join(', ')}`)
  }
  for (const id of ['core', ...FEATURE_IDS]) {
    const version = expectedBaselineVersion(id)
    const sql = baselineSql(id, 'sqlite').trim()
    if (version > 0 && sql.length === 0) throw new Error(`Feature ${id} has a baseline version but no SQL`)
    if (version === 0 && sql.length > 0) throw new Error(`Feature ${id} has SQL but baseline version 0`)
  }
  for (const id of [...OAUTH_FEATURES, ...TABLE_BASELINES]) {
    const created = listCreatedTables(baselineSql(id, 'sqlite'))
    const expected = [...FEATURES[id].tables]
    if (created.join('\n') !== expected.join('\n')) {
      throw new Error(`SQL tables do not match the registry for ${id}.\nSQL: ${created.join(', ')}\nRegistry: ${expected.join(', ')}`)
    }
  }
}

assertBaselines()

function checksum(feature: string, dialect: SqlDriver['dialect']): string {
  return createHash('sha256').update(baselineSql(feature, dialect)).digest('hex')
}

export function migrationOrder(features: readonly FeatureId[]): FeatureId[] {
  const selected = new Set(features)
  return FEATURE_IDS.filter((id) => selected.has(id))
}

async function recordedVersion(db: SqlDriver, feature: string): Promise<number | null> {
  try {
    const row = await db.get<{ version: number | string | null }>('SELECT MAX(version) AS version FROM authvora_schema_migrations WHERE feature = ?', [feature])
    if (!row || row.version === null || row.version === undefined) return null
    const version = Number(row.version)
    return Number.isFinite(version) ? version : null
  } catch {
    return null
  }
}

async function ensureFeatureRow(db: SqlDriver, feature: string, at: string): Promise<void> {
  const existing = await db.get<{ feature: string }>('SELECT feature FROM authvora_features WHERE feature = ?', [feature])
  if (existing) return
  await db.run(
    'INSERT INTO authvora_features (feature, enabled_at, activation_status) VALUES (?, ?, ?)',
    [feature, at, 'complete'],
  )
}

async function applyFeature(store: AuthvoraStore, feature: string): Promise<boolean> {
  const expected = expectedBaselineVersion(feature)
  const current = await recordedVersion(store.db, feature)
  if (current !== null && current >= expected) {
    await ensureFeatureRow(store.db, feature, store.iso())
    return false
  }
  const sql = baselineSql(feature, store.db.dialect)
  if (sql.trim().length > 0) await store.db.exec(sql)
  await store.db.run(
    'INSERT INTO authvora_schema_migrations (feature, version, checksum, applied_at) VALUES (?, ?, ?, ?)',
    [feature, expected, checksum(feature, store.db.dialect), store.iso()],
  )
  await ensureFeatureRow(store.db, feature, store.iso())
  return true
}

export async function runMigrations(store: AuthvoraStore, features: readonly FeatureId[]): Promise<string[]> {
  const changed: string[] = []
  const order = ['core', ...migrationOrder(features)]
  for (const feature of order) {
    if (await applyFeature(store, feature)) changed.push(feature)
  }
  return changed
}

export async function readMigrationStatus(db: SqlDriver, features: readonly FeatureId[]): Promise<FeatureMigrationReport> {
  const order = ['core', ...migrationOrder(features)]
  const states: FeatureMigrationState[] = []
  for (const feature of order) {
    const version = await recordedVersion(db, feature)
    const expected = expectedBaselineVersion(feature)
    states.push({
      feature,
      version,
      applied: version !== null && version >= expected,
    })
  }
  const pending = states.filter((state) => !state.applied).map((state) => state.feature)
  return { migrated: pending.length === 0, features: states, pending }
}

export async function readTableNames(db: SqlDriver): Promise<string[]> {
  const rows = db.dialect === 'sqlite'
    ? await db.all<Record<string, unknown>>("SELECT name FROM sqlite_master WHERE type = 'table' AND name LIKE 'authvora_%'")
    : db.dialect === 'postgres'
      ? await db.all<Record<string, unknown>>("SELECT tablename AS name FROM pg_tables WHERE schemaname = current_schema() AND tablename LIKE 'authvora_%'")
      : await db.all<Record<string, unknown>>("SELECT table_name AS name FROM information_schema.tables WHERE table_schema = DATABASE() AND table_name LIKE 'authvora_%'")
  return rows.map((row) => rowText(row, 'name')).filter((name) => isAuthvoraTable(name)).sort()
}
