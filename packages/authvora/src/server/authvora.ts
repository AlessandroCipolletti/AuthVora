import { resolveConfig, redactConfig, type AuthvoraConfigInput, type ResolvedConfig } from '../config.js'
import { AuthvoraError, notImplemented, sanitizeDbError } from '../errors.js'
import { featureListReport, type FeatureListReport } from '../features/list.js'
import type { FeatureId } from '../features/registry.js'
import { openDriver } from '../storage/driver.js'
import { readMigrationStatus, runMigrations, type FeatureMigrationReport } from '../storage/migrations.js'
import { AuthvoraStore } from '../storage/store.js'
import { connectionFailure, runDoctor, type DoctorReport } from './doctor.js'

export type { DoctorReport } from './doctor.js'
export type { FeatureMigrationReport } from '../storage/migrations.js'

export interface MigrateResult extends FeatureMigrationReport {
  changed: string[]
}

const unimplemented = (api: string) => (..._args: unknown[]): never => notImplemented(api)

export class Authvora {
  readonly features: {
    readonly selected: readonly FeatureId[]
    list: () => FeatureListReport
  }

  readonly users = {
    signup: unimplemented('users.signup'),
    login: unimplemented('users.login'),
    updateProfile: unimplemented('users.updateProfile'),
    get: unimplemented('users.get'),
  }

  readonly sessions = {
    create: unimplemented('sessions.create'),
    refresh: unimplemented('sessions.refresh'),
    logout: unimplemented('sessions.logout'),
    verifyAccess: unimplemented('sessions.verifyAccess'),
    listForUser: unimplemented('sessions.listForUser'),
    revoke: unimplemented('sessions.revoke'),
    revokeAllForUser: unimplemented('sessions.revokeAllForUser'),
  }

  #config: ResolvedConfig
  #store?: AuthvoraStore
  #closed = false
  #ready: Promise<void>
  #tail: Promise<void> = Promise.resolve()

  constructor(input: AuthvoraConfigInput) {
    this.#config = resolveConfig(input)
    this.features = {
      selected: this.#config.features,
      list: () => featureListReport(),
    }
    const opening = this.#open()
    this.#ready = opening
    opening.catch(() => undefined)
  }

  async #open(): Promise<void> {
    let driver
    try {
      driver = await openDriver(this.#config.databaseUrl, this.#config.sqliteDriver ? { sqlite: this.#config.sqliteDriver } : undefined)
    } catch (error) {
      throw sanitizeDbError(error)
    }
    this.#store = new AuthvoraStore(driver, this.#config.now)
    if (!this.#config.autoMigrate) return
    try {
      await runMigrations(this.#store, this.#config.features)
    } catch (error) {
      throw sanitizeDbError(error, 'MIGRATION_FAILED')
    }
  }

  #enqueue<T>(fn: () => Promise<T>): Promise<T> {
    const run = this.#tail.then(fn, fn)
    this.#tail = run.then(() => undefined, () => undefined)
    return run
  }

  async #readyStore(): Promise<AuthvoraStore> {
    try {
      await this.#ready
    } catch (error) {
      throw sanitizeDbError(error)
    }
    if (!this.#store) throw new AuthvoraError('DATABASE_UNREACHABLE', 'Database connection failed.')
    return this.#store
  }

  redactedConfig(): Record<string, unknown> {
    return redactConfig(this.#config)
  }

  async migrate(): Promise<MigrateResult> {
    return this.#enqueue(async () => {
      const store = await this.#readyStore()
      try {
        const changed = await runMigrations(store, this.#config.features)
        const status = await readMigrationStatus(store.db, this.#config.features)
        return { ...status, changed }
      } catch (error) {
        throw sanitizeDbError(error, 'MIGRATION_FAILED')
      }
    })
  }

  async migrationStatus(): Promise<FeatureMigrationReport> {
    return this.#enqueue(async () => {
      const store = await this.#readyStore()
      return readMigrationStatus(store.db, this.#config.features)
    })
  }

  async doctor(): Promise<DoctorReport> {
    return this.#enqueue(async () => {
      try {
        const store = await this.#readyStore()
        return await runDoctor(store, this.#config)
      } catch (error) {
        return connectionFailure(this.#config, error)
      }
    })
  }

  async close(): Promise<void> {
    await this.#enqueue(async () => {
      try {
        await this.#ready
      } catch {
        return
      }
      if (this.#closed || !this.#store) return
      this.#closed = true
      await this.#store.close()
    })
  }
}

export function createAuthvora(input: AuthvoraConfigInput): Authvora {
  const databaseUrl = input?.storage?.databaseUrl
  if (typeof databaseUrl !== 'string' || databaseUrl.trim() === '') {
    throw new AuthvoraError('INVALID_CONFIG', 'storage.databaseUrl is required.')
  }
  return new Authvora(input)
}
