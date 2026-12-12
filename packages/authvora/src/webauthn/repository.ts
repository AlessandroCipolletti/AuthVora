import type { AuthvoraStore } from '../storage/store.js'

export interface ChallengeRecord {
  id: string
  type: 'registration' | 'authentication'
  userId: string | null
  email: string | null
  stepUp: boolean
  acceptedTerms: boolean
  profileJson: string | null
  expiresAt: string
}

export interface NewChallenge {
  id: string
  challengeHash: string
  type: 'registration' | 'authentication'
  userId: string | null
  email: string | null
  stepUp: boolean
  acceptedTerms: boolean
  profileJson: string | null
  expiresAt: string
  createdAt: string
}

export interface CredentialRecord {
  id: string
  userId: string
  credentialId: string
  publicKey: string
  signCount: number
  transports: string | null
  aaguid: string | null
  nickname: string | null
  createdAt: string
}

export interface NewCredential {
  id: string
  userId: string
  credentialId: string
  publicKey: string
  signCount: number
  transports: string | null
  aaguid: string | null
  nickname: string | null
  createdAt: string
}

interface ChallengeRow {
  id: string
  type: string
  user_id: string | null
  email: string | null
  step_up: unknown
  accepted_terms: unknown
  profile_json: string | null
  expires_at: string
  consumed_at: string | null
}

interface CredentialRow {
  id: string
  user_id: string
  credential_id: string
  public_key: string
  sign_count: number | string
  transports: string | null
  aaguid: string | null
  nickname: string | null
  created_at: string
}

function flag(value: unknown): boolean {
  return value === true || value === 1 || value === '1'
}

function text(value: unknown): string | null {
  if (value === null || value === undefined || value === '') return null
  return String(value)
}

function mapChallenge(row: ChallengeRow): ChallengeRecord {
  return {
    id: row.id,
    type: row.type === 'registration' ? 'registration' : 'authentication',
    userId: text(row.user_id),
    email: text(row.email),
    stepUp: flag(row.step_up),
    acceptedTerms: flag(row.accepted_terms),
    profileJson: text(row.profile_json),
    expiresAt: String(row.expires_at),
  }
}

function mapCredential(row: CredentialRow): CredentialRecord {
  return {
    id: row.id,
    userId: row.user_id,
    credentialId: row.credential_id,
    publicKey: row.public_key,
    signCount: Number(row.sign_count) || 0,
    transports: text(row.transports),
    aaguid: text(row.aaguid),
    nickname: text(row.nickname),
    createdAt: String(row.created_at),
  }
}

export class WebAuthnRepository {
  constructor(private readonly store: AuthvoraStore) {}

  transaction<T>(fn: () => Promise<T>): Promise<T> {
    return this.store.db.transaction(fn)
  }

  async insertChallenge(input: NewChallenge): Promise<void> {
    await this.store.db.run(
      `INSERT INTO authvora_webauthn_challenges (
        id, challenge_hash, type, user_id, email, step_up, accepted_terms, profile_json, expires_at, consumed_at, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?)`,
      [
        input.id,
        input.challengeHash,
        input.type,
        input.userId,
        input.email,
        input.stepUp ? 1 : 0,
        input.acceptedTerms ? 1 : 0,
        input.profileJson,
        input.expiresAt,
        input.createdAt,
      ],
    )
  }

  async consumeChallenge(challengeHash: string, type: 'registration' | 'authentication', nowIso: string): Promise<ChallengeRecord | undefined> {
    const row = await this.store.db.get<ChallengeRow>(
      `SELECT id, type, user_id, email, step_up, accepted_terms, profile_json, expires_at, consumed_at
       FROM authvora_webauthn_challenges WHERE challenge_hash = ? AND type = ?`,
      [challengeHash, type],
    )
    if (!row || row.consumed_at || String(row.expires_at) <= nowIso) return undefined
    const updated = await this.store.db.run(
      'UPDATE authvora_webauthn_challenges SET consumed_at = ? WHERE id = ? AND consumed_at IS NULL',
      [nowIso, row.id],
    )
    if (updated.changes !== 1) return undefined
    return mapChallenge(row)
  }

  async insertCredential(input: NewCredential): Promise<void> {
    await this.store.db.run(
      `INSERT INTO authvora_webauthn_credentials (
        id, user_id, credential_id, public_key, sign_count, transports, aaguid, nickname, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        input.id,
        input.userId,
        input.credentialId,
        input.publicKey,
        input.signCount,
        input.transports,
        input.aaguid,
        input.nickname,
        input.createdAt,
        input.createdAt,
      ],
    )
  }

  async listForUser(userId: string): Promise<CredentialRecord[]> {
    const rows = await this.store.db.all<CredentialRow>(
      `SELECT id, user_id, credential_id, public_key, sign_count, transports, aaguid, nickname, created_at
       FROM authvora_webauthn_credentials WHERE user_id = ? ORDER BY created_at ASC, id ASC`,
      [userId],
    )
    return rows.map(mapCredential)
  }

  async findByCredentialId(credentialId: string): Promise<CredentialRecord | undefined> {
    const row = await this.store.db.get<CredentialRow>(
      `SELECT id, user_id, credential_id, public_key, sign_count, transports, aaguid, nickname, created_at
       FROM authvora_webauthn_credentials WHERE credential_id = ?`,
      [credentialId],
    )
    return row ? mapCredential(row) : undefined
  }

  async findOwned(id: string, userId: string): Promise<CredentialRecord | undefined> {
    const row = await this.store.db.get<CredentialRow>(
      `SELECT id, user_id, credential_id, public_key, sign_count, transports, aaguid, nickname, created_at
       FROM authvora_webauthn_credentials WHERE id = ? AND user_id = ?`,
      [id, userId],
    )
    return row ? mapCredential(row) : undefined
  }

  async updateSignCount(id: string, signCount: number, updatedAt: string): Promise<void> {
    await this.store.db.run('UPDATE authvora_webauthn_credentials SET sign_count = ?, updated_at = ? WHERE id = ?', [signCount, updatedAt, id])
  }

  async deleteOwned(id: string, userId: string): Promise<boolean> {
    const result = await this.store.db.run('DELETE FROM authvora_webauthn_credentials WHERE id = ? AND user_id = ?', [id, userId])
    return result.changes === 1
  }
}
