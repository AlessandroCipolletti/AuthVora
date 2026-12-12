import { randomBytes, randomUUID } from 'node:crypto'
import type { ResolvedConfig } from '../config.js'
import { AuthvoraError, isAuthvoraError, sanitizeDbError } from '../errors.js'
import type { AuthvoraEvent, AuthvoraEventName } from '../identity/types.js'
import type { AuthvoraStore } from '../storage/store.js'
import { isDeliverableEvent, webhookBody } from './events.js'
import { postSignedWebhook } from './post.js'
import { WebhookRepository, type EndpointRow } from './repository.js'
import { decryptWebhookSecret, encryptWebhookSecret, requireWebhookKey } from './sign.js'
import { resolveWebhookTarget } from './ssrf.js'

const MAX_ENDPOINTS = 50
const MAX_ATTEMPTS = 8

export interface WebhookEndpoint {
  id: string
  url: string
  events: string[]
  enabled: boolean
  createdAt: string
  updatedAt: string
}

export interface WebhookEndpointCreated extends WebhookEndpoint {
  secret: string
}

export interface WebhookDeliveryReport {
  delivered: number
  failed: number
  pending: number
}

export interface WebhookEndpointInput {
  id?: string
  url?: unknown
  events?: unknown
  enabled?: unknown
}

export class WebhookService {
  private readonly repo: WebhookRepository

  constructor(
    private readonly store: AuthvoraStore,
    private readonly config: ResolvedConfig,
  ) {
    this.repo = new WebhookRepository(store)
  }

  async upsertEndpoint(input: WebhookEndpointInput): Promise<WebhookEndpoint | WebhookEndpointCreated> {
    if (typeof input.id === 'string' && input.id.length > 0) return this.update(input.id, input)
    return this.create(input)
  }

  async listEndpoints(): Promise<{ endpoints: WebhookEndpoint[] }> {
    this.requireEnabled()
    const rows = await this.guard(() => this.repo.list())
    return { endpoints: rows.map(present) }
  }

  async deleteEndpoint(id: string): Promise<{ ok: true }> {
    this.requireEnabled()
    if (!isId(id)) throw new AuthvoraError('WEBHOOK_NOT_FOUND', 'Webhook endpoint not found.')
    const existing = await this.guard(() => this.repo.find(id))
    if (!existing) throw new AuthvoraError('WEBHOOK_NOT_FOUND', 'Webhook endpoint not found.')
    await this.guard(() => this.repo.delete(id))
    return { ok: true }
  }

  async deliverDue(): Promise<WebhookDeliveryReport> {
    this.requireEnabled()
    const now = this.store.iso()
    const cutoff = new Date(this.config.now().getTime() - 60_000).toISOString()
    await this.guard(() => this.repo.releaseStale(cutoff))
    const rows = await this.guard(() => this.repo.due(now))
    let delivered = 0
    let failed = 0
    for (const row of rows) {
      const owned = await this.guard(() => this.repo.claim(row.id, now))
      if (!owned) continue
      const outcome = await this.send(row)
      if (outcome === 'delivered') delivered += 1
      if (outcome === 'failed') failed += 1
    }
    const pending = await this.guard(() => this.repo.countPending())
    return { delivered, failed, pending }
  }

  private async create(input: WebhookEndpointInput): Promise<WebhookEndpointCreated> {
    this.requireEnabled()
    const url = await this.cleanUrl(input.url, true)
    const events = cleanEvents(input.events, false)
    const enabled = input.enabled === undefined ? true : cleanEnabled(input.enabled)
    const key = requireWebhookKey(this.config)
    const count = await this.guard(() => this.repo.count())
    if (count >= MAX_ENDPOINTS) throw new AuthvoraError('INVALID_INPUT', 'Too many webhook endpoints.')
    const secret = `awhsec_${randomBytes(32).toString('hex')}`
    const at = this.store.iso()
    const id = randomUUID()
    await this.guard(() =>
      this.repo.insert({
        id,
        url,
        ciphertext: encryptWebhookSecret(secret, key),
        events: JSON.stringify(events),
        enabled: enabled ? 1 : 0,
        at,
      }),
    )
    return { id, url, events, enabled, createdAt: at, updatedAt: at, secret }
  }

  private async update(id: string, input: WebhookEndpointInput): Promise<WebhookEndpoint> {
    this.requireEnabled()
    if (!isId(id)) throw new AuthvoraError('WEBHOOK_NOT_FOUND', 'Webhook endpoint not found.')
    if (input.url === undefined && input.events === undefined && input.enabled === undefined) {
      throw new AuthvoraError('INVALID_INPUT', 'Webhook endpoint patch is empty.')
    }
    const existing = await this.guard(() => this.repo.find(id))
    if (!existing) throw new AuthvoraError('WEBHOOK_NOT_FOUND', 'Webhook endpoint not found.')
    const url = input.url === undefined ? existing.url : await this.cleanUrl(input.url, true)
    const events = input.events === undefined ? parseEvents(existing.events) : cleanEvents(input.events, true)
    const enabled = input.enabled === undefined ? flag(existing.enabled) : cleanEnabled(input.enabled)
    const at = this.store.iso()
    await this.guard(() => this.repo.update({ id, url, events: JSON.stringify(events), enabled: enabled ? 1 : 0, at }))
    return { id, url, events, enabled, createdAt: existing.created_at, updatedAt: at }
  }

  private async send(row: { id: string; endpoint_id: string; event: string; payload_json: string; attempts: number | string }): Promise<'delivered' | 'failed' | 'pending'> {
    const attempts = Number(row.attempts) + 1
    const at = this.store.iso()
    const endpoint = await this.guard(() => this.repo.find(row.endpoint_id))
    if (!endpoint || !flag(endpoint.enabled)) {
      const later = new Date(this.config.now().getTime() + 30_000).toISOString()
      await this.guard(() => this.repo.postpone(row.id, later, at))
      return 'pending'
    }
    let permanent: string | null = null
    let retry = false
    let status = 0
    try {
      const target = await resolveWebhookTarget(endpoint.url, this.config.webhooks.allowLoopback)
      let secret: string
      try {
        secret = decryptWebhookSecret(endpoint.secret_ciphertext, requireWebhookKey(this.config))
      } catch (error) {
        if (isAuthvoraError(error) && error.code !== 'WEBHOOK_KEY_MISSING' && error.code !== 'WEBHOOK_KEY_WEAK') throw error
        permanent = 'secret_unreadable'
        secret = ''
      }
      if (!permanent) {
        const timestamp = String(Math.floor(this.config.now().getTime() / 1000))
        status = await postSignedWebhook({ target, secret, event: row.event, body: row.payload_json, timestamp })
        if (status >= 200 && status < 300) {
          const saved = await this.guard(() =>
            this.repo.mark({ id: row.id, status: 'delivered', attempts, nextAttemptAt: at, lastError: null, at }),
          )
          if (saved) await this.emit('webhook.delivered', row)
          return saved ? 'delivered' : 'pending'
        }
        retry = status === 408 || status === 429 || status >= 500 || (status >= 300 && status < 400) || status === 0
        permanent = retry ? null : `http_${status}`
      }
    } catch (error) {
      if (isAuthvoraError(error) && error.code === 'WEBHOOK_URL_REJECTED') permanent = 'url_rejected'
      else if (isAuthvoraError(error)) throw error
      else retry = true
    }
    if (permanent || (retry && attempts >= MAX_ATTEMPTS)) {
      const reason = permanent ?? (status > 0 ? `http_${status}` : 'request_failed')
      const saved = await this.guard(() =>
        this.repo.mark({
          id: row.id,
          status: 'failed',
          attempts,
          nextAttemptAt: at,
          lastError: errorText(status, permanent),
          at,
        }),
      )
      if (saved) await this.emit('webhook.failed', row, reason)
      return saved ? 'failed' : 'pending'
    }
    const delay = Math.min(3600, 2 ** attempts)
    const next = new Date(this.config.now().getTime() + delay * 1000).toISOString()
    await this.guard(() =>
      this.repo.mark({
        id: row.id,
        status: 'pending',
        attempts,
        nextAttemptAt: next,
        lastError: errorText(status, null),
        at,
      }),
    )
    return 'pending'
  }

  private async emit(event: 'webhook.delivered' | 'webhook.failed', row: { endpoint_id: string; payload_json: string }, reason?: string): Promise<void> {
    if (!this.config.hooks.onEvent) return
    const payload: AuthvoraEvent = {
      schemaVersion: 1,
      eventId: randomUUID(),
      event,
      timestamp: this.store.iso(),
      userId: userIdFrom(row.payload_json),
      endpointId: row.endpoint_id,
    }
    if (reason) payload.reason = reason
    await this.config.hooks.onEvent(payload)
  }

  private requireEnabled(): void {
    if (!this.config.features.includes('webhooks')) {
      throw new AuthvoraError('FEATURE_DISABLED', 'Feature webhooks is not enabled.')
    }
  }

  private async cleanUrl(value: unknown, required: boolean): Promise<string> {
    if (value === undefined && !required) return ''
    if (typeof value !== 'string' || value.trim() === '') {
      throw new AuthvoraError('INVALID_INPUT', 'Webhook URL is required.')
    }
    const url = value.trim()
    await resolveWebhookTarget(url, this.config.webhooks.allowLoopback)
    return url
  }

  private async guard<T>(fn: () => Promise<T>): Promise<T> {
    try {
      return await fn()
    } catch (error) {
      throw mapWebhookDb(error)
    }
  }
}

export async function enqueueWebhookEvent(store: AuthvoraStore, config: ResolvedConfig, event: AuthvoraEvent): Promise<void> {
  if (!config.features.includes('webhooks')) return
  if (!isDeliverableEvent(event.event)) return
  const repo = new WebhookRepository(store)
  let endpoints: EndpointRow[]
  try {
    endpoints = await repo.listEnabled()
  } catch (error) {
    throw mapWebhookDb(error)
  }
  const payload = webhookBody(event)
  const at = store.iso()
  for (const endpoint of endpoints) {
    const events = parseEvents(endpoint.events)
    if (events.length > 0 && !events.includes(event.event)) continue
    try {
      await repo.insertDelivery({
        id: randomUUID(),
        endpointId: endpoint.id,
        eventId: event.eventId,
        event: event.event,
        payload,
        at,
      })
    } catch (error) {
      throw mapWebhookDb(error)
    }
  }
}

function present(row: EndpointRow): WebhookEndpoint {
  return {
    id: row.id,
    url: row.url,
    events: parseEvents(row.events),
    enabled: flag(row.enabled),
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  }
}

function parseEvents(value: string): string[] {
  try {
    const parsed = JSON.parse(value) as unknown
    if (!Array.isArray(parsed) || parsed.some((item) => typeof item !== 'string')) return []
    return parsed
  } catch {
    return []
  }
}

function cleanEvents(value: unknown, present: boolean): string[] {
  if (value === undefined) {
    if (present) throw new AuthvoraError('INVALID_INPUT', 'Webhook events must be an array.')
    return []
  }
  if (!Array.isArray(value)) throw new AuthvoraError('INVALID_INPUT', 'Webhook events must be an array.')
  if (value.length > 36) throw new AuthvoraError('INVALID_INPUT', 'Webhook events list is too long.')
  const events: AuthvoraEventName[] = []
  for (const item of value) {
    if (typeof item !== 'string' || item.length > 64) throw new AuthvoraError('INVALID_INPUT', 'Webhook event name is invalid.')
    if (item === 'webhook.delivered' || item === 'webhook.failed') {
      throw new AuthvoraError('INVALID_INPUT', 'That event is not sent to webhook endpoints.')
    }
    if (!isDeliverableEvent(item)) throw new AuthvoraError('INVALID_INPUT', 'Webhook event name is invalid.')
    if (!events.includes(item)) events.push(item)
  }
  return events
}

function cleanEnabled(value: unknown): boolean {
  if (typeof value !== 'boolean') throw new AuthvoraError('INVALID_INPUT', 'Webhook enabled must be true or false.')
  return value
}

function flag(value: number | string | boolean): boolean {
  return value === true || value === 1 || value === '1'
}

function isId(value: string): boolean {
  return /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(value)
}

function userIdFrom(payload: string): string {
  try {
    const parsed = JSON.parse(payload) as { userId?: unknown }
    return typeof parsed.userId === 'string' ? parsed.userId : ''
  } catch {
    return ''
  }
}

function errorText(status: number, permanent: string | null): string {
  if (permanent === 'url_rejected') return 'Webhook URL is not allowed.'
  if (permanent === 'secret_unreadable') return 'Webhook secret could not be read.'
  if (status >= 100 && status <= 599) return `Webhook returned ${status}.`
  return 'Webhook request failed.'
}

function mapWebhookDb(error: unknown): AuthvoraError {
  if (isAuthvoraError(error)) return error
  const message = error instanceof Error ? error.message : String(error)
  if (/no such table|does not exist|doesn't exist/i.test(message) && /authvora_/i.test(message)) {
    return new AuthvoraError('MIGRATIONS_PENDING', 'Run migrate before using webhook methods.')
  }
  return sanitizeDbError(error)
}
