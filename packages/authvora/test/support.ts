import assert from 'node:assert/strict'
import { AuthvoraError, type IssuedSession, type WebhookEndpoint, type WebhookEndpointCreated } from 'authvora/server'

export type AuthHandler = (request: Request) => Promise<Response>

export async function rejected(promise: Promise<unknown>): Promise<AuthvoraError> {
  try {
    await promise
  } catch (error) {
    if (error instanceof AuthvoraError) return error
    throw error
  }
  return assert.fail('expected a rejection')
}

export function defined<T>(value: T | null | undefined): T {
  assert.ok(value !== undefined && value !== null)
  return value
}

export function present(value: unknown): string {
  if (typeof value !== 'string' || value.length === 0) assert.fail('expected a string')
  return value
}

export function requireRecord(value: Record<string, unknown> | null): Record<string, unknown> {
  assert.ok(value)
  return value
}

export function nested(value: unknown, ...keys: string[]): unknown {
  let current = value
  for (const key of keys) {
    assert.ok(current && typeof current === 'object')
    current = (current as Record<string, unknown>)[key]
  }
  return current
}

export function createdWebhook(endpoint: WebhookEndpoint | WebhookEndpointCreated): WebhookEndpointCreated {
  if (!('secret' in endpoint)) assert.fail('expected a new webhook secret')
  return endpoint
}

export function issuedSession(value: IssuedSession | { ok: true }): IssuedSession {
  if (!('accessToken' in value) || typeof value.accessToken !== 'string') assert.fail('expected a session')
  return value
}
