import type { AuthvoraStore } from '../storage/store.js'

export interface SecretRecord {
  id: string
  userId: string
  ciphertext: string
  status: 'pending' | 'active'
  createdAt: string
}

export interface RecoveryRecord {
  id: string
  codeHash: string
  usedAt: string | null
}

export interface MfaTokenRecord {
  id: string
  userId: string
  tokenHash: string
  purpose: 'verify' | 'enroll'
  amr: string
  expiresAt: string
  attempts: number
}

interface SecretRow {
  id: string
  user_id: string
  secret_ciphertext: string
  status: string
  created_at: string
}

interface RecoveryRow {
  id: string
  code_hash: string
  used_at: string | null
}

interface MfaRow {
  id: string
  user_id: string
  token_hash: string
  purpose: string
  amr: string
  expires_at: string
  attempts: number | string
  consumed_at: string | null
}

function text(value: unknown): string | null {
  if (value === null || value === undefined || value === '') return null
  return String(value)
}

export class TotpRepository {
  constructor(private readonly store: AuthvoraStore) {}

  transaction<T>(fn: () => Promise<T>): Promise<T> {
    return this.store.db.transaction(fn)
  }

  async findByStatus(userId: string, status: 'pending' | 'active'): Promise<SecretRecord | undefined> {
    const row = await this.store.db.get<SecretRow>(
      `SELECT id, user_id, secret_ciphertext, status, created_at
       FROM authvora_totp_secrets WHERE user_id = ? AND status = ? ORDER BY created_at DESC LIMIT 1`,
      [userId, status],
    )
    if (!row) return undefined
    return {
      id: row.id,
      userId: row.user_id,
      ciphertext: row.secret_ciphertext,
      status: row.status === 'active' ? 'active' : 'pending',
      createdAt: String(row.created_at),
    }
  }

  async deletePending(userId: string): Promise<void> {
    await this.store.db.run("DELETE FROM authvora_totp_secrets WHERE user_id = ? AND status = 'pending'", [userId])
  }

  async insertSecret(id: string, userId: string, ciphertext: string, status: 'pending' | 'active', createdAt: string): Promise<void> {
    await this.store.db.run(
      'INSERT INTO authvora_totp_secrets (id, user_id, secret_ciphertext, status, created_at, confirmed_at) VALUES (?, ?, ?, ?, ?, NULL)',
      [id, userId, ciphertext, status, createdAt],
    )
  }

  async activate(id: string, userId: string, confirmedAt: string): Promise<void> {
    await this.store.db.run("DELETE FROM authvora_totp_secrets WHERE user_id = ? AND id <> ?", [userId, id])
    await this.store.db.run("UPDATE authvora_totp_secrets SET status = 'active', confirmed_at = ? WHERE id = ? AND user_id = ?", [
      confirmedAt,
      id,
      userId,
    ])
  }

  async deleteAllForUser(userId: string): Promise<void> {
    await this.store.db.run('DELETE FROM authvora_totp_secrets WHERE user_id = ?', [userId])
    await this.store.db.run('DELETE FROM authvora_totp_recovery_codes WHERE user_id = ?', [userId])
  }

  async replaceRecoveryCodes(userId: string, codes: Array<{ id: string; codeHash: string }>, createdAt: string): Promise<void> {
    await this.store.db.run('DELETE FROM authvora_totp_recovery_codes WHERE user_id = ?', [userId])
    for (const code of codes) {
      await this.store.db.run(
        'INSERT INTO authvora_totp_recovery_codes (id, user_id, code_hash, used_at, created_at) VALUES (?, ?, ?, NULL, ?)',
        [code.id, userId, code.codeHash, createdAt],
      )
    }
  }

  async unusedRecoveryCodes(userId: string): Promise<RecoveryRecord[]> {
    const rows = await this.store.db.all<RecoveryRow>(
      'SELECT id, code_hash, used_at FROM authvora_totp_recovery_codes WHERE user_id = ? AND used_at IS NULL',
      [userId],
    )
    return rows.map((row) => ({ id: row.id, codeHash: row.code_hash, usedAt: text(row.used_at) }))
  }

  async markRecoveryUsed(id: string, usedAt: string): Promise<boolean> {
    const result = await this.store.db.run('UPDATE authvora_totp_recovery_codes SET used_at = ? WHERE id = ? AND used_at IS NULL', [usedAt, id])
    return result.changes === 1
  }
}

export class MfaRepository {
  constructor(private readonly store: AuthvoraStore) {}

  async insert(input: {
    id: string
    userId: string
    tokenHash: string
    purpose: 'verify' | 'enroll'
    amr: string
    expiresAt: string
    createdAt: string
  }): Promise<void> {
    await this.store.db.run(
      `INSERT INTO authvora_mfa_tokens (
        id, user_id, token_hash, purpose, amr, expires_at, consumed_at, attempts, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, NULL, 0, ?)`,
      [input.id, input.userId, input.tokenHash, input.purpose, input.amr, input.expiresAt, input.createdAt],
    )
  }

  async findOpen(tokenHash: string, nowIso: string): Promise<MfaTokenRecord | undefined> {
    const row = await this.store.db.get<MfaRow>(
      `SELECT id, user_id, token_hash, purpose, amr, expires_at, attempts, consumed_at
       FROM authvora_mfa_tokens WHERE token_hash = ?`,
      [tokenHash],
    )
    if (!row || row.consumed_at || String(row.expires_at) <= nowIso) return undefined
    return {
      id: row.id,
      userId: row.user_id,
      tokenHash: row.token_hash,
      purpose: row.purpose === 'enroll' ? 'enroll' : 'verify',
      amr: row.amr,
      expiresAt: String(row.expires_at),
      attempts: Number(row.attempts) || 0,
    }
  }

  async incrementAttempts(id: string): Promise<number> {
    await this.store.db.run('UPDATE authvora_mfa_tokens SET attempts = attempts + 1 WHERE id = ? AND consumed_at IS NULL', [id])
    const row = await this.store.db.get<{ attempts: number | string }>('SELECT attempts FROM authvora_mfa_tokens WHERE id = ?', [id])
    return Number(row?.attempts) || 0
  }

  async consume(id: string, consumedAt: string): Promise<boolean> {
    const result = await this.store.db.run('UPDATE authvora_mfa_tokens SET consumed_at = ? WHERE id = ? AND consumed_at IS NULL', [consumedAt, id])
    return result.changes === 1
  }
}
