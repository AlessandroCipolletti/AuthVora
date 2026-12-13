import { isAuthvoraError, redactMessage } from '../errors.js'
import { readImportFile } from './import-file.js'
import { featureListReport } from '../features/list.js'
import { readManifest } from '../manifest/index.js'
import { openAuthvora } from './open.js'
import type { Authvora } from '../server/authvora.js'

export { AUTHVORA_VERSION } from '../version.js'
export { disableFeatureCommand, enableFeaturesCommand } from './lifecycle.js'
export { initCommand, inspectCommand } from './init.js'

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

export function manifestCommand() {
  return readManifest()
}

export async function importCommand(
  env: NodeJS.ProcessEnv,
  kind: 'users' | 'tenants' | 'members',
  file: string,
  featuresFlag?: string,
) {
  const body = readImportFile(file)
  return withAuth(env, featuresFlag, (auth) => auth.import[kind](body))
}

export function commandError(error: unknown): { code: string; message: string; details?: Record<string, unknown> } {
  if (isAuthvoraError(error)) {
    return Object.keys(error.details).length > 0
      ? { code: error.code, message: error.message, details: error.details }
      : { code: error.code, message: error.message }
  }
  return { code: 'COMMAND_FAILED', message: redactMessage(error) }
}
