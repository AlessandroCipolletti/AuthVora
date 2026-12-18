import type { AuthvoraEvent, AuthvoraEventName } from '../identity/types.js'

/** In-process only. Posting these would enqueue another delivery. */
const EVENTS: Record<AuthvoraEventName, 'deliver' | 'lifecycle'> = {
  'user.created': 'deliver',
  'user.updated': 'deliver',
  'user.disabled': 'deliver',
  'user.soft_deleted': 'deliver',
  'user.hard_deleted': 'deliver',
  'session.created': 'deliver',
  'session.refreshed': 'deliver',
  'session.revoked': 'deliver',
  'password.changed': 'deliver',
  'email.verified': 'deliver',
  'email.change_requested': 'deliver',
  'email.changed': 'deliver',
  'password.reset_requested': 'deliver',
  'oauth.linked': 'deliver',
  'oauth.unlinked': 'deliver',
  'passkey.registered': 'deliver',
  'passkey.removed': 'deliver',
  'passkey.authenticated': 'deliver',
  'totp.enrolled': 'deliver',
  'totp.disabled': 'deliver',
  'mfa.challenged': 'deliver',
  'mfa.verified': 'deliver',
  'email_otp.requested': 'deliver',
  'email_otp.verified': 'deliver',
  'tenant.created': 'deliver',
  'tenant.renamed': 'deliver',
  'tenant.founder_transferred': 'deliver',
  'member.added': 'deliver',
  'member.removed': 'deliver',
  'member.role_changed': 'deliver',
  'invite.created': 'deliver',
  'invite.accepted': 'deliver',
  'invite.revoked': 'deliver',
  'invite.expired': 'deliver',
  'api_key.rotated': 'deliver',
  'mcp.client_registered': 'deliver',
  'mcp.token_issued': 'deliver',
  'mcp.token_revoked': 'deliver',
  'webhook.delivered': 'lifecycle',
  'webhook.failed': 'lifecycle',
}

export function isDeliverableEvent(value: string): value is AuthvoraEventName {
  return EVENTS[value as AuthvoraEventName] === 'deliver'
}

export function webhookBody(event: AuthvoraEvent): string {
  const body: Record<string, unknown> = {
    schemaVersion: event.schemaVersion,
    eventId: event.eventId,
    event: event.event,
    timestamp: event.timestamp,
    userId: event.userId,
  }
  if (event.sessionId !== undefined) body.sessionId = event.sessionId
  if (event.reason !== undefined) body.reason = event.reason
  if (event.fields !== undefined) body.fields = event.fields
  if (event.email !== undefined) body.email = event.email
  if (event.provider !== undefined) body.provider = event.provider
  if (event.tenantId !== undefined) body.tenantId = event.tenantId
  if (event.targetUserId !== undefined) body.targetUserId = event.targetUserId
  if (event.inviteId !== undefined) body.inviteId = event.inviteId
  if (event.clientId !== undefined) body.clientId = event.clientId
  if (event.endpointId !== undefined) body.endpointId = event.endpointId
  return JSON.stringify(body)
}
