import type { AuthvoraStore } from '../storage/store.js'
import type { OAuthProviderId } from './types.js'

export interface OAuthStateRecord {
  redirectUri: string
  returnUrl: string | null
  nonce: string | null
  codeVerifier: string
  acceptedTerms: boolean
  linkUserId: string | null
}

export interface OAuthIdentityRecord {
  id: string
  userId: string
  provider: OAuthProviderId
  subject: string
  email: string | null
}

export type ExchangeTake = { status: 'ok'; userId: string } | { status: 'reused' } | { status: 'invalid' }

interface StateRow {
  id: string
  code_verifier: string | null
  nonce: string | null
  redirect_uri: string
  return_url: string | null
  accepted_terms: unknown
  link_user_id: string | null
  expires_at: string
  consumed_at: string | null
}

interface IdentityRow {
  id: string
  user_id: string
  provider: string
  subject: string
  email: string | null
}

interface ExchangeRow {
  id: string
  user_id: string
  expires_at: string
  consumed_at: string | null
}

function flag(value: unknown): boolean {
  return value === true || value === 1 || value === '1'
}

function text(value: unknown): string | null {
  if (value === undefined || value === null) return null
  const next = String(value)
  return next.length > 0 ? next : null
}

export class OAuthRepository {
  constructor(private readonly store: AuthvoraStore) {}

  transaction<T>(fn: () => Promise<T>): Promise<T> {
    return this.store.db.transaction(fn)
  }

  async insertState(input: {
    id: string
    provider: OAuthProviderId
    stateHash: string
    codeVerifier: string
    nonce: string | null
    redirectUri: string
    returnUrl: string | null
    acceptedTerms: boolean
    linkUserId: string | null
    expiresAt: string
    createdAt: string
  }): Promise<void> {
    await this.store.db.run(
      `INSERT INTO authvora_oauth_states (
        id, provider, state_hash, code_verifier, nonce, redirect_uri, return_url,
        accepted_terms, link_user_id, expires_at, consumed_at, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?)`,
      [
        input.id,
        input.provider,
        input.stateHash,
        input.codeVerifier,
        input.nonce,
        input.redirectUri,
        input.returnUrl,
        input.acceptedTerms ? 1 : 0,
        input.linkUserId,
        input.expiresAt,
        input.createdAt,
      ],
    )
  }

  async takeState(provider: OAuthProviderId, stateHash: string, nowIso: string): Promise<OAuthStateRecord | undefined> {
    return this.transaction(async () => {
      const row = await this.store.db.get<StateRow>(
        `SELECT id, code_verifier, nonce, redirect_uri, return_url, accepted_terms, link_user_id, expires_at, consumed_at
         FROM authvora_oauth_states WHERE state_hash = ? AND provider = ?`,
        [stateHash, provider],
      )
      if (!row || row.consumed_at || row.expires_at <= nowIso || !row.code_verifier) return undefined
      const updated = await this.store.db.run(
        'UPDATE authvora_oauth_states SET consumed_at = ?, code_verifier = NULL WHERE id = ? AND consumed_at IS NULL',
        [nowIso, row.id],
      )
      if (updated.changes !== 1) return undefined
      return {
        redirectUri: row.redirect_uri,
        returnUrl: text(row.return_url),
        nonce: text(row.nonce),
        codeVerifier: row.code_verifier,
        acceptedTerms: flag(row.accepted_terms),
        linkUserId: text(row.link_user_id),
      }
    })
  }

  async findIdentity(provider: OAuthProviderId, subject: string): Promise<OAuthIdentityRecord | undefined> {
    const row = await this.store.db.get<IdentityRow>(
      'SELECT id, user_id, provider, subject, email FROM authvora_oauth_identities WHERE provider = ? AND subject = ?',
      [provider, subject],
    )
    return row ? mapIdentity(row) : undefined
  }

  async findUserProvider(userId: string, provider: OAuthProviderId): Promise<OAuthIdentityRecord | undefined> {
    const row = await this.store.db.get<IdentityRow>(
      'SELECT id, user_id, provider, subject, email FROM authvora_oauth_identities WHERE user_id = ? AND provider = ?',
      [userId, provider],
    )
    return row ? mapIdentity(row) : undefined
  }

  async listProviders(userId: string): Promise<OAuthProviderId[]> {
    const rows = await this.store.db.all<{ provider: string }>(
      'SELECT provider FROM authvora_oauth_identities WHERE user_id = ?',
      [userId],
    )
    return rows.map((row) => row.provider as OAuthProviderId)
  }

  async insertIdentity(input: {
    id: string
    userId: string
    provider: OAuthProviderId
    subject: string
    email: string | null
    createdAt: string
  }): Promise<void> {
    await this.store.db.run(
      `INSERT INTO authvora_oauth_identities (id, user_id, provider, subject, email, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
      [input.id, input.userId, input.provider, input.subject, input.email, input.createdAt, input.createdAt],
    )
  }

  async updateIdentityEmail(id: string, email: string, updatedAt: string): Promise<void> {
    await this.store.db.run('UPDATE authvora_oauth_identities SET email = ?, updated_at = ? WHERE id = ?', [email, updatedAt, id])
  }

  async deleteIdentity(userId: string, provider: OAuthProviderId): Promise<boolean> {
    const result = await this.store.db.run('DELETE FROM authvora_oauth_identities WHERE user_id = ? AND provider = ?', [userId, provider])
    return result.changes > 0
  }

  async insertExchange(input: {
    id: string
    provider: OAuthProviderId
    codeHash: string
    userId: string
    expiresAt: string
    createdAt: string
  }): Promise<void> {
    await this.store.db.run(
      `INSERT INTO authvora_oauth_exchange_codes (id, provider, code_hash, user_id, expires_at, consumed_at, created_at)
       VALUES (?, ?, ?, ?, ?, NULL, ?)`,
      [input.id, input.provider, input.codeHash, input.userId, input.expiresAt, input.createdAt],
    )
  }

  async takeExchange(provider: OAuthProviderId, codeHash: string, nowIso: string): Promise<ExchangeTake> {
    return this.transaction(async () => {
      const row = await this.store.db.get<ExchangeRow>(
        'SELECT id, user_id, expires_at, consumed_at FROM authvora_oauth_exchange_codes WHERE code_hash = ? AND provider = ?',
        [codeHash, provider],
      )
      if (!row) return { status: 'invalid' }
      if (row.consumed_at) return { status: 'reused' }
      if (row.expires_at <= nowIso) return { status: 'invalid' }
      const updated = await this.store.db.run(
        'UPDATE authvora_oauth_exchange_codes SET consumed_at = ? WHERE id = ? AND consumed_at IS NULL',
        [nowIso, row.id],
      )
      if (updated.changes !== 1) return { status: 'reused' }
      return { status: 'ok', userId: row.user_id }
    })
  }
}

function mapIdentity(row: IdentityRow): OAuthIdentityRecord {
  return {
    id: row.id,
    userId: row.user_id,
    provider: row.provider as OAuthProviderId,
    subject: row.subject,
    email: text(row.email),
  }
}
