import { AuthvoraError } from '../errors.js'
import { FeatureSelectionError, resolveFeatureSelection, type FeatureId } from './registry.js'

export interface FeatureSources {
  features?: string | readonly string[]
  featureEnv?: string | null
  envValue?: string | null
}

export function resolveConfiguredFeatures(sources: FeatureSources): FeatureId[] {
  try {
    if (sources.features !== undefined) {
      if (typeof sources.features === 'string' && sources.features.trim() === '') return []
      return resolveFeatureSelection(sources.features)
    }
    if (sources.featureEnv === null) return []
    const fromEnv = sources.featureEnv ?? sources.envValue
    if (!fromEnv || fromEnv.trim() === '') return []
    return resolveFeatureSelection(fromEnv)
  } catch (error) {
    if (error instanceof FeatureSelectionError) {
      throw new AuthvoraError(error.code, error.message)
    }
    throw error
  }
}
