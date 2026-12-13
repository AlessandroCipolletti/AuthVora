import { AuthvoraError } from '../errors.js'
import { resolveConfiguredFeatures } from '../features/configured.js'
import { CORE_FEATURE, FEATURES, FEATURE_IDS, UNSUPPORTED_FEATURE_IDS, isFeatureId, type FeatureId } from '../features/registry.js'
import { openAuthvora } from './open.js'

export interface FeatureActivationReport {
  feature: FeatureId
  policy: 'none'
  summary: string
  rows: number
}

export interface EnableReport {
  ok: true
  action: 'enable'
  apply: boolean
  unchanged: boolean
  databaseReachable: boolean
  changesDatabase: boolean
  droppedTables: false
  features: FeatureId[]
  dependencies: FeatureId[]
  tables: string[]
  routes: string[]
  events: string[]
  config: string[]
  env: string[]
  activation: FeatureActivationReport[]
  authvoraFeatures: string
}

export interface DisableReport {
  ok: true
  action: 'disable'
  apply: boolean
  feature: FeatureId
  liveState: string
  blocked: boolean
  dependents: FeatureId[]
  changesDatabase: false
  droppedTables: false
  authvoraFeatures: string
  message: string
}

function tokensOf(tokens: readonly string[]): string[] {
  return tokens.flatMap((token) => token.split(',')).map((token) => token.trim()).filter((token) => token.length > 0)
}

function parseRequested(tokens: readonly string[]): FeatureId[] {
  const names = tokensOf(tokens)
  if (names.length === 0) {
    throw new AuthvoraError('INVALID_INPUT', 'Name at least one feature. Core is always on. Run authvora features list.')
  }
  let usedAll = false
  const ids: FeatureId[] = []
  for (const token of names) {
    if (token === 'core') throw new AuthvoraError('INVALID_INPUT', 'Core is always on.')
    if (token === 'all') {
      usedAll = true
      continue
    }
    if ((UNSUPPORTED_FEATURE_IDS as readonly string[]).includes(token)) {
      throw new AuthvoraError('UNSUPPORTED_FEATURE', `${token} is not a v1 feature.`)
    }
    if (!isFeatureId(token)) throw new AuthvoraError('UNKNOWN_FEATURE', `Unknown feature ${token}. Run authvora features list.`)
    if (!ids.includes(token)) ids.push(token)
  }
  if (usedAll) return [...FEATURE_IDS]
  if (ids.length === 0) throw new AuthvoraError('INVALID_INPUT', 'Name at least one feature. Core is always on.')
  return ids
}

function expand(ids: readonly FeatureId[]): FeatureId[] {
  const selected = new Set(ids)
  for (let pass = 0; pass < FEATURE_IDS.length; pass += 1) {
    let grew = false
    for (const id of selected) {
      for (const required of FEATURES[id].requires.all) {
        if (!selected.has(required)) {
          selected.add(required)
          grew = true
        }
      }
    }
    if (!grew) break
  }
  for (const id of selected) {
    const anyOf = FEATURES[id].requires.any
    if (anyOf.length > 0 && !anyOf.some((required) => selected.has(required))) {
      throw new AuthvoraError('FEATURE_DEPENDENCY_MISSING', `${id} requires one of ${anyOf.join(', ')}.`)
    }
  }
  return FEATURE_IDS.filter((id) => selected.has(id))
}

function currentFromEnv(env: NodeJS.ProcessEnv): FeatureId[] {
  return resolveConfiguredFeatures({ featureEnv: env.AUTHVORA_FEATURES ?? null })
}

function unique(values: readonly string[]): string[] {
  const seen = new Set<string>()
  const result: string[] = []
  for (const value of values) {
    if (seen.has(value)) continue
    seen.add(value)
    result.push(value)
  }
  return result
}

function collect(ids: readonly FeatureId[], pick: (feature: FeatureId) => readonly string[]): string[] {
  return unique(ids.flatMap((id) => [...pick(id)]))
}

export async function enableFeaturesCommand(
  env: NodeJS.ProcessEnv,
  tokens: readonly string[],
  options: { apply?: boolean } = {},
): Promise<EnableReport> {
  const requested = parseRequested(tokens)
  const current = currentFromEnv(env)
  const closure = expand(requested)
  const dependencies = closure.filter((id) => !requested.includes(id))
  const combined = FEATURE_IDS.filter((id) => current.includes(id) || closure.includes(id))
  const apply = options.apply === true
  const databaseUrl = env.AUTHVORA_DATABASE_URL?.trim()
  if (apply && !databaseUrl) throw new AuthvoraError('INVALID_CONFIG', 'AUTHVORA_DATABASE_URL is required.')

  let databaseReachable = false
  let present = new Set<string>()
  let pending: string[] = []
  let unchanged = false
  if (databaseUrl) {
    const auth = openAuthvora(env, undefined, combined)
    try {
      const report = await auth.doctor()
      const database = report.checks.find((check) => check.id === 'database')
      if (!database?.ok) {
        if (apply) {
          throw new AuthvoraError(database?.code ?? 'DATABASE_UNREACHABLE', database?.detail ?? 'Database connection failed.')
        }
      } else {
        databaseReachable = true
        present = new Set(report.presentTables)
        pending = report.pending
        if (apply) {
          const migrated = await auth.migrate()
          unchanged = migrated.changed.length === 0
        } else {
          unchanged = pending.length === 0
        }
      }
    } finally {
      await auth.close()
    }
  }

  const added = closure.filter((id) => !current.includes(id) || pending.includes(id))
  const tableSource = added.length > 0 ? added : closure
  const featureTables = databaseReachable
    ? collect(tableSource, (id) => FEATURES[id].tables).filter((table) => !present.has(table))
    : collect(closure, (id) => FEATURES[id].tables)
  const coreTables = !databaseReachable || pending.includes('core')
    ? CORE_FEATURE.tables.filter((table) => !present.has(table))
    : []
  const tables = unique([...coreTables, ...featureTables])
  return {
    ok: true,
    action: 'enable',
    apply,
    unchanged,
    databaseReachable,
    changesDatabase: apply && !unchanged,
    droppedTables: false,
    features: requested,
    dependencies,
    tables,
    routes: collect(added, (id) => FEATURES[id].routes),
    events: collect(added, (id) => FEATURES[id].events),
    config: collect(added, (id) => FEATURES[id].config),
    env: collect(added, (id) => FEATURES[id].env),
    activation: closure.map((feature) => ({
      feature,
      policy: 'none',
      summary: FEATURES[feature].activation.summary,
      rows: 0,
    })),
    authvoraFeatures: `AUTHVORA_FEATURES=${combined.join(',')}`,
  }
}

export function disableFeatureCommand(env: NodeJS.ProcessEnv, tokens: readonly string[], options: { apply?: boolean } = {}): DisableReport {
  const names = tokensOf(tokens)
  if (names.length !== 1) {
    throw new AuthvoraError('INVALID_INPUT', 'features disable takes one feature id. Disabling a feature does not drop tables.')
  }
  const token = names[0] ?? ''
  if (token === 'core') throw new AuthvoraError('INVALID_INPUT', 'Core is always on.')
  if ((UNSUPPORTED_FEATURE_IDS as readonly string[]).includes(token)) {
    throw new AuthvoraError('UNSUPPORTED_FEATURE', `${token} is not a v1 feature.`)
  }
  if (!isFeatureId(token)) throw new AuthvoraError('UNKNOWN_FEATURE', `Unknown feature ${token}. Run authvora features list.`)
  if (options.apply === true) {
    throw new AuthvoraError(
      'INVALID_INPUT',
      'features disable does not change the database. Remove the id from AUTHVORA_FEATURES after the plan says blocked is false.',
    )
  }
  const current = currentFromEnv(env)
  const dependents = current.filter((id) => FEATURES[id].requires.all.includes(token))
  const blocked = dependents.length > 0
  const remaining = current.filter((id) => id !== token)
  const listed = current.includes(token)
  const message = blocked
    ? `Remove ${dependents.join(', ')} before removing ${token}. Disabling a feature does not drop tables.`
    : listed
      ? `Remove ${token} from AUTHVORA_FEATURES. Disabling a feature does not drop tables.`
      : `${token} is not in AUTHVORA_FEATURES. Disabling a feature does not drop tables.`
  return {
    ok: true,
    action: 'disable',
    apply: false,
    feature: token,
    liveState: blocked ? `Required by ${dependents.join(', ')}.` : FEATURES[token].liveState,
    blocked,
    dependents,
    changesDatabase: false,
    droppedTables: false,
    authvoraFeatures: `AUTHVORA_FEATURES=${blocked ? current.join(',') : remaining.join(',')}`,
    message,
  }
}
