import { CORE_FEATURE, FEATURE_IDS, FEATURE_PRESETS, FEATURES, UNSUPPORTED_FEATURE_IDS, type FeatureId } from './registry.js'

export interface FeatureListEntry {
  id: FeatureId
  summary: string
  requires: { all: FeatureId[]; any: FeatureId[] }
  tables: string[]
  routes: string[]
  events: string[]
  config: string[]
  env: string[]
  docs: string
}

export interface FeatureListReport {
  core: {
    id: 'core'
    alwaysOn: true
    summary: string
    tables: string[]
    routes: string[]
    events: string[]
    config: string[]
    env: string[]
    docs: string
  }
  features: FeatureListEntry[]
  presets: Array<{ id: string; features: FeatureId[] }>
  unsupported: string[]
}

export function featureListReport(): FeatureListReport {
  return {
    core: {
      id: 'core',
      alwaysOn: true,
      summary: CORE_FEATURE.summary,
      tables: [...CORE_FEATURE.tables],
      routes: [...CORE_FEATURE.routes],
      events: [...CORE_FEATURE.events],
      config: [...CORE_FEATURE.config],
      env: [...CORE_FEATURE.env],
      docs: CORE_FEATURE.docs,
    },
    features: FEATURE_IDS.map((id) => {
      const item = FEATURES[id]
      return {
        id,
        summary: item.summary,
        requires: { all: [...item.requires.all], any: [...item.requires.any] },
        tables: [...item.tables],
        routes: [...item.routes],
        events: [...item.events],
        config: [...item.config],
        env: [...item.env],
        docs: item.docs,
      }
    }),
    presets: [{ id: 'all', features: [...FEATURE_PRESETS.all] }],
    unsupported: [...UNSUPPORTED_FEATURE_IDS],
  }
}
