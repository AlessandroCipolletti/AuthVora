import type { AuthvoraStore } from '../storage/store.js'

export type AbuseAction = 'login' | 'password_reset' | 'otp' | 'email_change'

export interface AttemptRow {
  key: string
  action: AbuseAction
  count: number
  windowStartedAt: string
  lockedUntil: string | null
}

interface AttemptSqlRow {
  attempt_key: string
  action: string
  attempt_count: number | string
  window_started_at: string
  locked_until: string | null
}

export class AuthAttemptRepository {
  constructor(private readonly store: AuthvoraStore) {}

  async get(key: string, action: AbuseAction): Promise<AttemptRow | undefined> {
    const row = await this.store.db.get<AttemptSqlRow>(
      `SELECT attempt_key, action, attempt_count, window_started_at, locked_until
       FROM authvora_auth_attempts WHERE attempt_key = ? AND action = ?`,
      [key, action],
    )
    if (!row) return undefined
    if (row.action !== 'login' && row.action !== 'password_reset' && row.action !== 'otp' && row.action !== 'email_change') return undefined
    return {
      key: row.attempt_key,
      action: row.action,
      count: Number(row.attempt_count) || 0,
      windowStartedAt: String(row.window_started_at),
      lockedUntil: row.locked_until ? String(row.locked_until) : null,
    }
  }

  /**
   * Inserts or updates only when `previous` is still the stored row.
   * Parallel attempts then cannot both write the same count.
   */
  async compareAndSet(next: AttemptRow, previous: AttemptRow | undefined): Promise<boolean> {
    if (!previous) {
      try {
        await this.store.db.run(
          `INSERT INTO authvora_auth_attempts (attempt_key, action, attempt_count, window_started_at, locked_until)
           VALUES (?, ?, ?, ?, ?)`,
          [next.key, next.action, next.count, next.windowStartedAt, next.lockedUntil],
        )
        return true
      } catch (error) {
        if (isUniqueViolation(error)) return false
        throw error
      }
    }
    const result = await this.store.db.run(
      `UPDATE authvora_auth_attempts
       SET attempt_count = ?, window_started_at = ?, locked_until = ?
       WHERE attempt_key = ? AND action = ?
         AND attempt_count = ? AND window_started_at = ?
         AND ((locked_until IS NULL AND ? IS NULL) OR locked_until = ?)`,
      [
        next.count,
        next.windowStartedAt,
        next.lockedUntil,
        next.key,
        next.action,
        previous.count,
        previous.windowStartedAt,
        previous.lockedUntil,
        previous.lockedUntil,
      ],
    )
    return result.changes === 1
  }

  async delete(key: string, action: AbuseAction): Promise<void> {
    await this.store.db.run('DELETE FROM authvora_auth_attempts WHERE attempt_key = ? AND action = ?', [key, action])
  }
}

function isUniqueViolation(error: unknown): boolean {
  const code = error && typeof error === 'object' && 'code' in error ? String((error as { code?: unknown }).code ?? '') : ''
  if (/SQLITE_CONSTRAINT|23505|ER_DUP_ENTRY/i.test(code)) return true
  const message = error instanceof Error ? error.message : String(error)
  return /unique constraint|duplicate key|duplicate entry/i.test(message)
}
