import type { AuthvoraStore } from '../storage/store.js'
import type { McpAuthMethod } from './types.js'

export interface McpClientRecord {
  id: string
  clientId: string
  clientName: string | null
  redirectUris: string[]
  scopes: string[]
  authMethod: McpAuthMethod
  secretHash: string | null
}

export interface McpAuthorizationRecord {
  id: string
  codeHash: string | null
  clientId: string
  redirectUri: string
  codeChallenge: string
  state: string | null
  scopes: string[]
  userId: string | null
  status: string
  expiresAt: string
  consumedAt: string | null
}

export interface McpRefreshRecord {
  id: string
  tokenHash: string
  familyId: string
  clientId: string
  userId: string
  scopes: string[]
  expiresAt: string
  revokedAt: string | null
  rotatedAt: string | null
}

export interface NewMcpClient {
  id: string
  clientId: string
  clientName: string | null
  redirectUris: string[]
  scopes: string[]
  authMethod: McpAuthMethod
  secretHash: string | null
  createdAt: string
}

export interface NewMcpSession {
  id: string
  clientId: string
  redirectUri: string
  codeChallenge: string
  state: string | null
  stateHash: string | null
  resource: string | null
  scopes: string[]
  expiresAt: string
  createdAt: string
}

export interface NewMcpRefresh {
  id: string
  tokenHash: string
  familyId: string
  clientId: string
  userId: string
  scopes: string[]
  expiresAt: string
  createdAt: string
}

interface ClientRow {
  id: string
  client_id: string
  client_name: string | null
  redirect_uris: string
  scopes: string
  token_endpoint_auth_method: string
  client_secret_hash: string | null
}

interface SessionRow {
  id: string
  authorization_code_hash: string | null
  client_id: string
  redirect_uri: string
  code_challenge: string
  state: string | null
  scopes: string
  user_id: string | null
  status: string
  expires_at: string
  consumed_at: string | null
}

interface RefreshRow {
  id: string
  token_hash: string
  token_family_id: string
  client_id: string
  user_id: string
  scopes: string
  expires_at: string
  revoked_at: string | null
  rotated_at: string | null
}

const CLIENT_COLUMNS = 'id, client_id, client_name, redirect_uris, scopes, token_endpoint_auth_method, client_secret_hash'
const SESSION_COLUMNS = 'id, authorization_code_hash, client_id, redirect_uri, code_challenge, state, scopes, user_id, status, expires_at, consumed_at'
const REFRESH_COLUMNS = 'id, token_hash, token_family_id, client_id, user_id, scopes, expires_at, revoked_at, rotated_at'

export class McpRepository {
  constructor(private readonly store: AuthvoraStore) {}

  transaction<T>(fn: () => Promise<T>): Promise<T> {
    return this.store.db.transaction(fn)
  }

  async insertClient(input: NewMcpClient): Promise<void> {
    await this.store.db.run(
      `INSERT INTO authvora_mcp_oauth_clients (
        id, client_id, client_name, redirect_uris, scopes, token_endpoint_auth_method, client_secret_hash, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        input.id,
        input.clientId,
        input.clientName,
        JSON.stringify(input.redirectUris),
        JSON.stringify(input.scopes),
        input.authMethod,
        input.secretHash,
        input.createdAt,
        input.createdAt,
      ],
    )
  }

  async findClient(clientId: string): Promise<McpClientRecord | undefined> {
    const row = await this.store.db.get<ClientRow>(
      `SELECT ${CLIENT_COLUMNS} FROM authvora_mcp_oauth_clients WHERE client_id = ?`,
      [clientId],
    )
    return row ? mapClient(row) : undefined
  }

  async insertSession(input: NewMcpSession): Promise<void> {
    await this.store.db.run(
      `INSERT INTO authvora_mcp_authorization_sessions (
        id, authorization_code_hash, client_id, redirect_uri, code_challenge, code_challenge_method,
        state, state_hash, resource, scopes, user_id, status, expires_at, consumed_at, created_at, updated_at
      ) VALUES (?, NULL, ?, ?, ?, 'S256', ?, ?, ?, ?, NULL, 'pending', ?, NULL, ?, ?)`,
      [
        input.id,
        input.clientId,
        input.redirectUri,
        input.codeChallenge,
        input.state,
        input.stateHash,
        input.resource,
        JSON.stringify(input.scopes),
        input.expiresAt,
        input.createdAt,
        input.createdAt,
      ],
    )
  }

  async findSession(id: string): Promise<McpAuthorizationRecord | undefined> {
    const row = await this.store.db.get<SessionRow>(
      `SELECT ${SESSION_COLUMNS} FROM authvora_mcp_authorization_sessions WHERE id = ?`,
      [id],
    )
    return row ? mapSession(row) : undefined
  }

  async findSessionByCodeHash(codeHash: string): Promise<McpAuthorizationRecord | undefined> {
    const row = await this.store.db.get<SessionRow>(
      `SELECT ${SESSION_COLUMNS} FROM authvora_mcp_authorization_sessions WHERE authorization_code_hash = ?`,
      [codeHash],
    )
    return row ? mapSession(row) : undefined
  }

  async authorizeSession(id: string, userId: string, codeHash: string, at: string): Promise<boolean> {
    const result = await this.store.db.run(
      `UPDATE authvora_mcp_authorization_sessions
       SET authorization_code_hash = ?, user_id = ?, status = 'authorized', updated_at = ?
       WHERE id = ? AND status = 'pending' AND consumed_at IS NULL AND authorization_code_hash IS NULL`,
      [codeHash, userId, at, id],
    )
    return result.changes === 1
  }

  async consumeSession(id: string, at: string): Promise<boolean> {
    const result = await this.store.db.run(
      `UPDATE authvora_mcp_authorization_sessions
       SET consumed_at = ?, status = 'consumed', updated_at = ?
       WHERE id = ? AND status = 'authorized' AND consumed_at IS NULL`,
      [at, at, id],
    )
    return result.changes === 1
  }

  async insertRefresh(input: NewMcpRefresh): Promise<void> {
    await this.store.db.run(
      `INSERT INTO authvora_mcp_refresh_tokens (
        id, token_hash, token_family_id, client_id, user_id, scopes, expires_at, revoked_at, rotated_at, replaced_by_token_id, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, NULL, NULL, ?)`,
      [input.id, input.tokenHash, input.familyId, input.clientId, input.userId, JSON.stringify(input.scopes), input.expiresAt, input.createdAt],
    )
  }

  async findRefreshByHash(tokenHash: string): Promise<McpRefreshRecord | undefined> {
    const row = await this.store.db.get<RefreshRow>(
      `SELECT ${REFRESH_COLUMNS} FROM authvora_mcp_refresh_tokens WHERE token_hash = ?`,
      [tokenHash],
    )
    return row ? mapRefresh(row) : undefined
  }

  async markRotated(id: string, at: string, expiresAfter: string): Promise<boolean> {
    const result = await this.store.db.run(
      `UPDATE authvora_mcp_refresh_tokens
       SET rotated_at = ?
       WHERE id = ? AND rotated_at IS NULL AND revoked_at IS NULL AND expires_at > ?`,
      [at, id, expiresAfter],
    )
    return result.changes === 1
  }

  async setReplacedBy(id: string, replacementId: string): Promise<void> {
    await this.store.db.run('UPDATE authvora_mcp_refresh_tokens SET replaced_by_token_id = ? WHERE id = ?', [replacementId, id])
  }

  async revokeFamily(familyId: string, at: string): Promise<void> {
    await this.store.db.run(
      'UPDATE authvora_mcp_refresh_tokens SET revoked_at = ? WHERE token_family_id = ? AND revoked_at IS NULL',
      [at, familyId],
    )
  }
}

function mapClient(row: ClientRow): McpClientRecord {
  const method = row.token_endpoint_auth_method
  const authMethod: McpAuthMethod = method === 'client_secret_basic' || method === 'client_secret_post' ? method : 'none'
  return {
    id: row.id,
    clientId: row.client_id,
    clientName: row.client_name,
    redirectUris: stringList(row.redirect_uris),
    scopes: stringList(row.scopes),
    authMethod,
    secretHash: row.client_secret_hash,
  }
}

function mapSession(row: SessionRow): McpAuthorizationRecord {
  return {
    id: row.id,
    codeHash: row.authorization_code_hash,
    clientId: row.client_id,
    redirectUri: row.redirect_uri,
    codeChallenge: row.code_challenge,
    state: row.state,
    scopes: stringList(row.scopes),
    userId: row.user_id,
    status: row.status,
    expiresAt: row.expires_at,
    consumedAt: row.consumed_at,
  }
}

function mapRefresh(row: RefreshRow): McpRefreshRecord {
  return {
    id: row.id,
    tokenHash: row.token_hash,
    familyId: row.token_family_id,
    clientId: row.client_id,
    userId: row.user_id,
    scopes: stringList(row.scopes),
    expiresAt: row.expires_at,
    revokedAt: row.revoked_at,
    rotatedAt: row.rotated_at,
  }
}

function stringList(value: string | null): string[] {
  if (!value) return []
  try {
    const parsed: unknown = JSON.parse(value)
    if (!Array.isArray(parsed)) return []
    return parsed.filter((item): item is string => typeof item === 'string')
  } catch {
    return []
  }
}
