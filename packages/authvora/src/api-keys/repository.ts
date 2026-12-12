import type { AuthvoraStore } from '../storage/store.js'

export interface ApiKeyRecord {
  id: string
  tenantId: string
  prefix: string
  secretHash: string
  createdAt: string
  rotatedAt: string
}

export interface ApiKeyCandidate {
  tenantId: string
  founderUserId: string
  secretHash: string
}

interface KeyRow {
  id: string
  tenant_id: string
  prefix: string
  secret_hash: string
  created_at: string
  rotated_at: string
}

export class ApiKeyRepository {
  constructor(private readonly store: AuthvoraStore) {}

  transaction<T>(fn: () => Promise<T>): Promise<T> {
    return this.store.db.transaction(fn)
  }

  async findByTenant(tenantId: string): Promise<ApiKeyRecord | undefined> {
    const row = await this.store.db.get<KeyRow>(
      'SELECT id, tenant_id, prefix, secret_hash, created_at, rotated_at FROM authvora_tenant_api_keys WHERE tenant_id = ?',
      [tenantId],
    )
    return row ? mapKey(row) : undefined
  }

  async findByPrefix(prefix: string): Promise<ApiKeyCandidate[]> {
    const rows = await this.store.db.all<KeyRow & { founder_user_id: string }>(
      `SELECT k.tenant_id, k.secret_hash, t.founder_user_id
       FROM authvora_tenant_api_keys k
       JOIN authvora_tenants t ON t.id = k.tenant_id
       WHERE k.prefix = ?`,
      [prefix],
    )
    return rows.map((row) => ({
      tenantId: String(row.tenant_id),
      founderUserId: String(row.founder_user_id),
      secretHash: String(row.secret_hash),
    }))
  }

  async insert(record: ApiKeyRecord): Promise<void> {
    await this.store.db.run(
      `INSERT INTO authvora_tenant_api_keys (id, tenant_id, prefix, secret_hash, created_at, rotated_at)
       VALUES (?, ?, ?, ?, ?, ?)`,
      [record.id, record.tenantId, record.prefix, record.secretHash, record.createdAt, record.rotatedAt],
    )
  }

  async replace(tenantId: string, prefix: string, secretHash: string, rotatedAt: string): Promise<void> {
    await this.store.db.run(
      'UPDATE authvora_tenant_api_keys SET prefix = ?, secret_hash = ?, rotated_at = ? WHERE tenant_id = ?',
      [prefix, secretHash, rotatedAt, tenantId],
    )
  }
}

function mapKey(row: KeyRow): ApiKeyRecord {
  return {
    id: String(row.id),
    tenantId: String(row.tenant_id),
    prefix: String(row.prefix),
    secretHash: String(row.secret_hash),
    createdAt: String(row.created_at),
    rotatedAt: String(row.rotated_at),
  }
}
