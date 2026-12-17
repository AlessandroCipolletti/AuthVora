import { AsyncLocalStorage } from 'node:async_hooks'
import { DatabaseSync } from 'node:sqlite'
import { AuthvoraError, isAuthvoraError } from '../errors.js'
import { bindParams, normalizeRow, splitStatements, toPg, type SchemaDialect } from './sql.js'

export type SqliteImplementation = 'better-sqlite3' | 'node:sqlite'

export interface SqlDriver {
  dialect: SchemaDialect
  sqliteImplementation?: SqliteImplementation
  exec(sql: string): Promise<void>
  get<T>(sql: string, params?: unknown[]): Promise<T | undefined>
  all<T>(sql: string, params?: unknown[]): Promise<T[]>
  run(sql: string, params?: unknown[]): Promise<{ changes: number }>
  transaction<T>(fn: () => Promise<T>): Promise<T>
  close(): Promise<void>
}

export function sqlitePath(databaseUrl: string): string {
  if (databaseUrl === ':memory:' || databaseUrl === 'sqlite::memory:' || databaseUrl === 'sqlite://:memory:') return ':memory:'
  if (databaseUrl.startsWith('sqlite://')) return databaseUrl.slice('sqlite://'.length)
  if (databaseUrl.startsWith('sqlite:')) return databaseUrl.slice('sqlite:'.length)
  return databaseUrl
}

export function isMysqlUrl(databaseUrl: string): boolean {
  return databaseUrl.startsWith('mysql://') || databaseUrl.startsWith('mariadb://')
}

export function isPostgresUrl(databaseUrl: string): boolean {
  return databaseUrl.startsWith('postgres://') || databaseUrl.startsWith('postgresql://')
}

export function isSqliteUrl(databaseUrl: string): boolean {
  if (isPostgresUrl(databaseUrl) || isMysqlUrl(databaseUrl)) return false
  return databaseUrl === ':memory:' || databaseUrl.startsWith('sqlite:') || databaseUrl.startsWith('file:') || databaseUrl.endsWith('.sqlite')
}

export function mysqlConnectionUrl(databaseUrl: string): string {
  return databaseUrl.replace(/^mariadb:/i, 'mysql:')
}

export function assertSupportedDatabaseUrl(databaseUrl: string): void {
  if (!isSqliteUrl(databaseUrl) && !isPostgresUrl(databaseUrl) && !isMysqlUrl(databaseUrl)) {
    throw new AuthvoraError('UNSUPPORTED_DATABASE', 'Use a sqlite:, postgres:, postgresql:, mysql:, or mariadb: database URL.')
  }
  if (isSqliteUrl(databaseUrl) && sqlitePath(databaseUrl).trim() === '') {
    throw new AuthvoraError('UNSUPPORTED_DATABASE', 'SQLite URL is missing a file path or :memory:.')
  }
}

/** MySQL migrate may retry CREATE TABLE / CREATE INDEX. Ignore only those duplicates. */
export function isIgnorableDdlError(error: unknown): boolean {
  const record = error && typeof error === 'object' ? (error as { code?: unknown; errno?: unknown }) : undefined
  const code = record && record.code != null ? String(record.code) : ''
  const errno = record && record.errno != null ? Number(record.errno) : NaN
  if (code === 'ER_TABLE_EXISTS_ERROR' || code === 'ER_DUP_KEYNAME' || errno === 1050 || errno === 1061) return true
  const message = error instanceof Error ? error.message : String(error)
  if (/\bER_TABLE_EXISTS_ERROR\b|\bER_DUP_KEYNAME\b|duplicate key name/i.test(message)) return true
  return /already exists/i.test(message) && /\b(table|index)\b/i.test(message)
}

function packageLabel(moduleName: string): string {
  if (moduleName === 'mysql2' || moduleName.startsWith('mysql2/')) return 'mysql2'
  return moduleName
}

function isNativeBindingError(error: unknown): boolean {
  const code = error && typeof error === 'object' && 'code' in error ? String((error as { code?: unknown }).code ?? '') : ''
  const message = error instanceof Error ? error.message : String(error)
  return /ERR_DLOPEN_FAILED|NODE_MODULE_VERSION/i.test(code) || /could not locate the bindings file|ERR_DLOPEN_FAILED|NODE_MODULE_VERSION/i.test(message)
}

interface SyncStatement {
  get(...params: Array<string | number | bigint | null | Uint8Array>): unknown
  all(...params: Array<string | number | bigint | null | Uint8Array>): unknown[]
  run(...params: Array<string | number | bigint | null | Uint8Array>): { changes?: number | bigint }
}

interface SyncDatabase {
  exec(sql: string): unknown
  prepare(sql: string): SyncStatement
  close(): void
}

class SqliteDriver implements SqlDriver {
  dialect = 'sqlite' as const
  readonly sqliteImplementation: SqliteImplementation
  private readonly activeTx = new AsyncLocalStorage<true>()
  private queue: Promise<void> = Promise.resolve()
  private readonly db: SyncDatabase

  constructor(db: SyncDatabase, implementation: SqliteImplementation, file: boolean) {
    this.db = db
    this.sqliteImplementation = implementation
    db.exec('PRAGMA foreign_keys = ON')
    if (file) db.exec('PRAGMA journal_mode = WAL')
  }

  private exclusive<T>(fn: () => Promise<T>): Promise<T> {
    const run = this.queue.then(fn, fn)
    this.queue = run.then(() => undefined, () => undefined)
    return run
  }

  async exec(sql: string): Promise<void> {
    this.db.exec(sql)
  }

  async get<T>(sql: string, params: unknown[] = []): Promise<T | undefined> {
    return normalizeRow<T>(this.db.prepare(sql).get(...bindParams(params)))
  }

  async all<T>(sql: string, params: unknown[] = []): Promise<T[]> {
    return this.db.prepare(sql).all(...bindParams(params)).map((row) => normalizeRow<T>(row) as T)
  }

  async run(sql: string, params: unknown[] = []): Promise<{ changes: number }> {
    const result = this.db.prepare(sql).run(...bindParams(params))
    return { changes: Number(result.changes ?? 0) }
  }

  async transaction<T>(fn: () => Promise<T>): Promise<T> {
    if (this.activeTx.getStore()) return fn()
    return this.exclusive(() => this.activeTx.run(true, async () => {
      this.db.exec('BEGIN IMMEDIATE')
      try {
        const result = await fn()
        this.db.exec('COMMIT')
        return result
      } catch (error) {
        try {
          this.db.exec('ROLLBACK')
        } catch {
          // Prefer the original error.
        }
        throw error
      }
    }))
  }

  async close(): Promise<void> {
    this.db.close()
  }
}

type PgClient = {
  query: (sql: string, params?: unknown[]) => Promise<{ rows: unknown[]; rowCount: number | null }>
  release?: () => void
}

const postgresTransaction = new AsyncLocalStorage<PgClient>()

class PostgresDriver implements SqlDriver {
  dialect = 'postgres' as const
  private readonly pool: {
    query: (sql: string, params?: unknown[]) => Promise<{ rows: unknown[]; rowCount: number | null }>
    connect: () => Promise<PgClient>
    end: () => Promise<void>
  }

  constructor(pool: PostgresDriver['pool']) {
    this.pool = pool
  }

  private async query(sql: string, params: unknown[] = []): Promise<{ rows: unknown[]; rowCount: number | null }> {
    const text = toPg(sql)
    const client = postgresTransaction.getStore()
    const bound = bindParams(params)
    if (client) return client.query(text, bound)
    return this.pool.query(text, bound)
  }

  async exec(sql: string): Promise<void> {
    for (const statement of splitStatements(sql)) await this.query(statement)
  }

  async get<T>(sql: string, params?: unknown[]): Promise<T | undefined> {
    const result = await this.query(sql, params)
    return normalizeRow<T>(result.rows[0])
  }

  async all<T>(sql: string, params?: unknown[]): Promise<T[]> {
    const result = await this.query(sql, params)
    return result.rows.map((row) => normalizeRow<T>(row) as T)
  }

  async run(sql: string, params?: unknown[]): Promise<{ changes: number }> {
    const result = await this.query(sql, params)
    return { changes: result.rowCount ?? 0 }
  }

  async transaction<T>(fn: () => Promise<T>): Promise<T> {
    const existing = postgresTransaction.getStore()
    if (existing) return fn()
    const client = await this.pool.connect()
    return postgresTransaction.run(client, async () => {
      try {
        await client.query('BEGIN')
        const result = await fn()
        await client.query('COMMIT')
        return result
      } catch (error) {
        await client.query('ROLLBACK')
        throw error
      } finally {
        client.release?.()
      }
    })
  }

  async close(): Promise<void> {
    await this.pool.end()
  }
}

type MysqlQueryable = {
  query: (sql: string, params?: unknown[]) => Promise<[unknown, unknown]>
  release?: () => void
}

const mysqlTransaction = new AsyncLocalStorage<MysqlQueryable>()

class MysqlDriver implements SqlDriver {
  dialect = 'mysql' as const
  private readonly pool: MysqlQueryable & { getConnection: () => Promise<MysqlQueryable>; end: () => Promise<void> }

  constructor(pool: MysqlDriver['pool']) {
    this.pool = pool
  }

  private active(): MysqlQueryable {
    return mysqlTransaction.getStore() ?? this.pool
  }

  private async queryRows(sql: string, params: unknown[] = []): Promise<unknown[]> {
    const [rows] = await this.active().query(sql, bindParams(params))
    if (!Array.isArray(rows)) return []
    return rows.map((row) => normalizeRow(row))
  }

  async exec(sql: string): Promise<void> {
    for (const statement of splitStatements(sql)) {
      try {
        await this.active().query(statement)
      } catch (error) {
        if (!isIgnorableDdlError(error)) throw error
      }
    }
  }

  async get<T>(sql: string, params: unknown[] = []): Promise<T | undefined> {
    const rows = await this.queryRows(sql, params)
    return rows[0] as T | undefined
  }

  async all<T>(sql: string, params: unknown[] = []): Promise<T[]> {
    return (await this.queryRows(sql, params)) as T[]
  }

  async run(sql: string, params: unknown[] = []): Promise<{ changes: number }> {
    const [result] = await this.active().query(sql, bindParams(params))
    const changes = result && typeof result === 'object' && 'affectedRows' in result ? Number((result as { affectedRows: number }).affectedRows ?? 0) : 0
    return { changes }
  }

  async transaction<T>(fn: () => Promise<T>): Promise<T> {
    if (mysqlTransaction.getStore()) return fn()
    const connection = await this.pool.getConnection()
    return mysqlTransaction.run(connection, async () => {
      try {
        await connection.query('BEGIN')
        const result = await fn()
        await connection.query('COMMIT')
        return result
      } catch (error) {
        try {
          await connection.query('ROLLBACK')
        } catch {
          // Prefer the original error.
        }
        throw error
      } finally {
        connection.release?.()
      }
    })
  }

  async close(): Promise<void> {
    await this.pool.end()
  }
}

type ModuleLoader = (moduleName: string) => Promise<unknown>

function defaultLoad(moduleName: string): Promise<unknown> {
  const importer = new Function('moduleName', 'return import(moduleName)') as (name: string) => Promise<unknown>
  return importer(moduleName)
}

function moduleExports(loaded: unknown): Record<string, unknown> {
  return loaded !== null && typeof loaded === 'object' ? (loaded as Record<string, unknown>) : {}
}

function exported(record: Record<string, unknown>, name: string): unknown {
  const nested = record.default
  const fromDefault = nested !== null && typeof nested === 'object' ? (nested as Record<string, unknown>)[name] : undefined
  return record[name] ?? fromDefault
}

function readConstructor<Args extends unknown[], Instance>(value: unknown): (new (...args: Args) => Instance) | undefined {
  return typeof value === 'function' ? (value as new (...args: Args) => Instance) : undefined
}

function readFunction<Args extends unknown[], Result>(value: unknown): ((...args: Args) => Result) | undefined {
  return typeof value === 'function' ? (value as (...args: Args) => Result) : undefined
}

async function loadOptional(moduleName: string, load: ModuleLoader = defaultLoad): Promise<unknown> {
  try {
    return await load(moduleName)
  } catch (error) {
    if (isAuthvoraError(error)) throw error
    throw new AuthvoraError('STORAGE_DRIVER_MISSING', `Optional package "${packageLabel(moduleName)}" is not installed.`)
  }
}

async function openSqlite(databaseUrl: string, implementation: SqliteImplementation, load?: ModuleLoader): Promise<SqlDriver> {
  const path = sqlitePath(databaseUrl)
  const file = path !== ':memory:'
  if (implementation === 'better-sqlite3') {
    const loaded = moduleExports(await loadOptional('better-sqlite3', load))
    const Database = readConstructor<[string], SyncDatabase>(loaded.default ?? loaded)
    if (!Database) {
      throw new AuthvoraError('STORAGE_DRIVER_MISSING', 'Optional package "better-sqlite3" is not installed.')
    }
    return new SqliteDriver(new Database(path), implementation, file)
  }
  return new SqliteDriver(new DatabaseSync(path) as SyncDatabase, implementation, file)
}

export async function openDriver(
  databaseUrl: string,
  options?: { sqlite?: SqliteImplementation; load?: ModuleLoader },
): Promise<SqlDriver> {
  assertSupportedDatabaseUrl(databaseUrl)
  const load = options?.load
  if (isSqliteUrl(databaseUrl)) {
    if (options?.sqlite === 'node:sqlite') return openSqlite(databaseUrl, 'node:sqlite', load)
    try {
      return await openSqlite(databaseUrl, 'better-sqlite3', load)
    } catch (error) {
      if ((!isAuthvoraError(error) || error.code !== 'STORAGE_DRIVER_MISSING') && !isNativeBindingError(error)) throw error
      return openSqlite(databaseUrl, 'node:sqlite', load)
    }
  }
  if (isPostgresUrl(databaseUrl)) {
    const pg = moduleExports(await loadOptional('pg', load))
    const Pool = readConstructor<[{ connectionString: string }], ConstructorParameters<typeof PostgresDriver>[0]>(exported(pg, 'Pool'))
    if (!Pool) {
      throw new AuthvoraError('STORAGE_DRIVER_MISSING', 'Optional package "pg" is not installed.')
    }
    return new PostgresDriver(new Pool({ connectionString: databaseUrl }))
  }
  const mysql = moduleExports(await loadOptional('mysql2/promise', load))
  const createPool = readFunction<[string], ConstructorParameters<typeof MysqlDriver>[0]>(exported(mysql, 'createPool'))
  if (!createPool) {
    throw new AuthvoraError('STORAGE_DRIVER_MISSING', 'Optional package "mysql2" is not installed.')
  }
  return new MysqlDriver(createPool(mysqlConnectionUrl(databaseUrl)))
}
