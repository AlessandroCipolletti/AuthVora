import type { AuthvoraStore } from '../storage/store.js'

export interface EmailOtpRecord {
  id: string
  email: string
  codeHash: string
  expiresAt: string
  attempts: number
}

interface OtpRow {
  id: string
  email: string
  code_hash: string
  expires_at: string
  attempts: number | string
  consumed_at: string | null
}

export class EmailOtpRepository {
  constructor(private readonly store: AuthvoraStore) {}

  transaction<T>(fn: () => Promise<T>): Promise<T> {
    return this.store.db.transaction(fn)
  }

  async invalidateOpen(email: string, consumedAt: string): Promise<void> {
    await this.store.db.run(
      'UPDATE authvora_email_login_otps SET consumed_at = ? WHERE email = ? AND consumed_at IS NULL',
      [consumedAt, email],
    )
  }

  async insert(input: { id: string; email: string; codeHash: string; expiresAt: string; ip: string | null; createdAt: string }): Promise<void> {
    await this.store.db.run(
      `INSERT INTO authvora_email_login_otps (
        id, email, code_hash, expires_at, attempts, consumed_at, ip, created_at
      ) VALUES (?, ?, ?, ?, 0, NULL, ?, ?)`,
      [input.id, input.email, input.codeHash, input.expiresAt, input.ip, input.createdAt],
    )
  }

  async latestOpen(email: string): Promise<EmailOtpRecord | undefined> {
    const row = await this.store.db.get<OtpRow>(
      `SELECT id, email, code_hash, expires_at, attempts, consumed_at
       FROM authvora_email_login_otps WHERE email = ? AND consumed_at IS NULL ORDER BY created_at DESC LIMIT 1`,
      [email],
    )
    if (!row || row.consumed_at) return undefined
    return {
      id: row.id,
      email: row.email,
      codeHash: row.code_hash,
      expiresAt: String(row.expires_at),
      attempts: Number(row.attempts) || 0,
    }
  }

  async noteFailure(id: string, attempts: number, consumedAt: string | null): Promise<void> {
    if (consumedAt) {
      await this.store.db.run('UPDATE authvora_email_login_otps SET attempts = ?, consumed_at = ? WHERE id = ?', [attempts, consumedAt, id])
      return
    }
    await this.store.db.run('UPDATE authvora_email_login_otps SET attempts = ? WHERE id = ?', [attempts, id])
  }

  async consume(id: string, consumedAt: string): Promise<boolean> {
    const result = await this.store.db.run(
      'UPDATE authvora_email_login_otps SET consumed_at = ? WHERE id = ? AND consumed_at IS NULL',
      [consumedAt, id],
    )
    return result.changes === 1
  }
}
