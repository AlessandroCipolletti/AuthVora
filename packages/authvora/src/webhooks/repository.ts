import type { AuthvoraStore } from '../storage/store.js'

export interface EndpointRow {
  id: string
  url: string
  secret_ciphertext: string
  events: string
  enabled: number | string | boolean
  created_at: string
  updated_at: string
}

export interface DeliveryRow {
  id: string
  endpoint_id: string
  event_id: string
  event: string
  payload_json: string
  attempts: number | string
}

const ENDPOINT_COLUMNS = 'id, url, secret_ciphertext, events, enabled, created_at, updated_at'

export class WebhookRepository {
  constructor(private readonly store: AuthvoraStore) {}

  async count(): Promise<number> {
    const row = await this.store.db.get<{ count: number | string }>('SELECT COUNT(*) AS count FROM authvora_webhook_endpoints')
    return Number(row?.count ?? 0)
  }

  async list(): Promise<EndpointRow[]> {
    return this.store.db.all<EndpointRow>(`SELECT ${ENDPOINT_COLUMNS} FROM authvora_webhook_endpoints ORDER BY created_at, id`)
  }

  async listEnabled(): Promise<EndpointRow[]> {
    return this.store.db.all<EndpointRow>(
      `SELECT ${ENDPOINT_COLUMNS} FROM authvora_webhook_endpoints WHERE enabled = 1 ORDER BY created_at, id`,
    )
  }

  async find(id: string): Promise<EndpointRow | undefined> {
    return this.store.db.get<EndpointRow>(`SELECT ${ENDPOINT_COLUMNS} FROM authvora_webhook_endpoints WHERE id = ?`, [id])
  }

  async insert(row: { id: string; url: string; ciphertext: string; events: string; enabled: number; at: string }): Promise<void> {
    await this.store.db.run(
      `INSERT INTO authvora_webhook_endpoints (id, url, secret_ciphertext, events, enabled, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
      [row.id, row.url, row.ciphertext, row.events, row.enabled, row.at, row.at],
    )
  }

  async update(row: { id: string; url: string; events: string; enabled: number; at: string }): Promise<void> {
    await this.store.db.run(
      'UPDATE authvora_webhook_endpoints SET url = ?, events = ?, enabled = ?, updated_at = ? WHERE id = ?',
      [row.url, row.events, row.enabled, row.at, row.id],
    )
  }

  async delete(id: string): Promise<void> {
    await this.store.db.run('DELETE FROM authvora_webhook_endpoints WHERE id = ?', [id])
  }

  async insertDelivery(row: {
    id: string
    endpointId: string
    eventId: string
    event: string
    payload: string
    at: string
  }): Promise<void> {
    try {
      await this.store.db.run(
        `INSERT INTO authvora_webhook_deliveries (
          id, endpoint_id, event_id, event, payload_json, status, attempts, next_attempt_at, last_error, created_at, updated_at
        )
        SELECT ?, ?, ?, ?, ?, 'pending', 0, ?, NULL, ?, ?
        FROM (SELECT 1 AS seed_row) AS seed
        WHERE NOT EXISTS (
          SELECT 1 FROM authvora_webhook_deliveries WHERE endpoint_id = ? AND event_id = ?
        )`,
        [row.id, row.endpointId, row.eventId, row.event, row.payload, row.at, row.at, row.at, row.endpointId, row.eventId],
      )
    } catch (error) {
      const message = error instanceof Error ? error.message : ''
      if (/unique|duplicate/i.test(message)) return
      throw error
    }
  }

  async releaseStale(cutoff: string): Promise<void> {
    await this.store.db.run(
      `UPDATE authvora_webhook_deliveries SET status = 'pending' WHERE status = 'sending' AND updated_at <= ?`,
      [cutoff],
    )
  }

  async due(now: string): Promise<DeliveryRow[]> {
    return this.store.db.all<DeliveryRow>(
      `SELECT d.id, d.endpoint_id, d.event_id, d.event, d.payload_json, d.attempts
       FROM authvora_webhook_deliveries d
       INNER JOIN authvora_webhook_endpoints e ON e.id = d.endpoint_id
       WHERE d.status = 'pending' AND d.next_attempt_at <= ? AND e.enabled = 1
       ORDER BY d.next_attempt_at, d.id
       LIMIT 25`,
      [now],
    )
  }

  async claim(id: string, now: string): Promise<boolean> {
    const result = await this.store.db.run(
      `UPDATE authvora_webhook_deliveries
       SET status = 'sending', updated_at = ?
       WHERE id = ? AND status = 'pending' AND next_attempt_at <= ?`,
      [now, id, now],
    )
    return result.changes === 1
  }

  async mark(row: { id: string; status: 'pending' | 'delivered' | 'failed'; attempts: number; nextAttemptAt: string; lastError: string | null; at: string }): Promise<boolean> {
    const result = await this.store.db.run(
      `UPDATE authvora_webhook_deliveries
       SET status = ?, attempts = ?, next_attempt_at = ?, last_error = ?, updated_at = ?
       WHERE id = ? AND status = 'sending'`,
      [row.status, row.attempts, row.nextAttemptAt, row.lastError, row.at, row.id],
    )
    return result.changes === 1
  }

  async postpone(id: string, nextAttemptAt: string, at: string): Promise<void> {
    await this.store.db.run(
      `UPDATE authvora_webhook_deliveries
       SET status = 'pending', next_attempt_at = ?, updated_at = ?
       WHERE id = ? AND status = 'sending'`,
      [nextAttemptAt, at, id],
    )
  }

  async countPending(): Promise<number> {
    const row = await this.store.db.get<{ count: number | string }>(
      `SELECT COUNT(*) AS count FROM authvora_webhook_deliveries WHERE status = 'pending'`,
    )
    return Number(row?.count ?? 0)
  }
}
