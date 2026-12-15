import { randomUUID } from 'node:crypto'
import type { ResolvedConfig } from '../config.js'
import { AuthvoraError } from '../errors.js'
import { hashToken, hashesEqual } from '../identity/jwt.js'
import type { AuthvoraEvent, AuthvoraEventName, AuthvoraHooks, AuthvoraUser, RequestContext } from '../identity/types.js'
import type { TenancyRepository } from './repository.js'
import { personalTenantName } from './text.js'
import type { InviteRecord, Tenant, TenantActor, TenantRole } from './types.js'

export const INVITE_TTL_MS = 48 * 60 * 60 * 1000

export type TenantEffect = (hooks: AuthvoraHooks) => Promise<void>

export interface TenantPlacement {
  tenantId: string | null
  role: TenantRole | null
}

type Access =
  | { kind: 'missing' }
  | { kind: 'denied' }
  | { kind: 'ok'; role: TenantRole; isFounder: boolean; tenant: Tenant }

export async function provisionPersonalTenant(
  repo: TenancyRepository,
  config: ResolvedConfig,
  user: AuthvoraUser,
  context: RequestContext,
  audit: (event: AuthvoraEvent, context: RequestContext) => Promise<void>,
  effects: TenantEffect[],
): Promise<AuthvoraEvent[]> {
  if (!config.features.includes('tenancy') || config.createPersonalTenantOnSignup === false) return []
  const iso = config.now().toISOString()
  if (await repo.earliestMembership(user.id)) return []
  if (await repo.earliestFounded(user.id)) return []
  const tenant: Tenant = {
    id: randomUUID(),
    name: personalTenantName(user),
    founderUserId: user.id,
    createdAt: iso,
    updatedAt: iso,
  }
  await repo.insertTenant(tenant)
  const memberId = randomUUID()
  await repo.insertMember({
    id: memberId,
    tenantId: tenant.id,
    userId: user.id,
    role: 'owner',
    createdAt: iso,
    updatedAt: iso,
  })
  const created = makeEvent('tenant.created', user.id, iso, { tenantId: tenant.id })
  const added = makeEvent('member.added', user.id, iso, { tenantId: tenant.id, targetUserId: user.id })
  await remember(repo, audit, created, context, { targetUserId: user.id, targetEmail: user.email, inviteId: null })
  await remember(repo, audit, added, context, { targetUserId: user.id, targetEmail: user.email, inviteId: null })
  effects.push(async (hooks) => {
    if (hooks.onTenantCreated) await hooks.onTenantCreated(tenant)
  })
  return [created, added]
}

export async function prepareInvite(
  repo: TenancyRepository,
  config: ResolvedConfig,
  tokenHash: string,
  email: string,
  presentedHash: string,
): Promise<InviteRecord> {
  const iso = config.now().toISOString()
  const invite = await repo.findInviteByHash(tokenHash)
  if (!invite || !hashesEqual(invite.tokenHash, presentedHash)) {
    hashesEqual(presentedHash, hashToken('missing-invite-token'))
    throw new AuthvoraError('INVITE_INVALID', 'Invite is invalid.')
  }
  if (invite.status === 'expired') throw new AuthvoraError('INVITE_EXPIRED', 'Invite is expired.')
  if (invite.status !== 'pending') throw new AuthvoraError('INVITE_INVALID', 'Invite is invalid.')
  if (invite.expiresAt <= iso) {
    const marked = await repo.markInvite(invite.id, 'expired', iso)
    if (marked) {
      const event = makeEvent('invite.expired', invite.invitedByUserId, iso, { tenantId: invite.tenantId, inviteId: invite.id, email: invite.email })
      await repo.insertMemberAudit({
        id: randomUUID(),
        tenantId: invite.tenantId,
        actorUserId: invite.invitedByUserId,
        targetUserId: null,
        targetEmail: invite.email,
        inviteId: invite.id,
        action: event.event,
        metadataJson: null,
        createdAt: iso,
      })
      if (config.hooks.onEvent) await config.hooks.onEvent(event)
    }
    throw new AuthvoraError('INVITE_EXPIRED', 'Invite is expired.')
  }
  if (!sameEmail(invite.email, email)) throw new AuthvoraError('INVITE_EMAIL_MISMATCH', 'Invite email does not match this account.')
  const actor = await actorFor(repo, invite.tenantId, invite.invitedByUserId)
  if (config.hooks.canInviteMembers) {
    const allowed = await config.hooks.canInviteMembers(invite.tenantId, actor, { action: 'accept', inviteId: invite.id })
    if (allowed !== true) {
      await repo.markInvite(invite.id, 'revoked', iso)
      const event = makeEvent('invite.revoked', invite.invitedByUserId, iso, { tenantId: invite.tenantId, inviteId: invite.id, email: invite.email, reason: 'not_allowed' })
      await repo.insertMemberAudit({
        id: randomUUID(),
        tenantId: invite.tenantId,
        actorUserId: invite.invitedByUserId,
        targetUserId: null,
        targetEmail: invite.email,
        inviteId: invite.id,
        action: event.event,
        metadataJson: null,
        createdAt: iso,
      })
      if (config.hooks.onEvent) await config.hooks.onEvent(event)
      throw new AuthvoraError('INVITE_NOT_ALLOWED', 'Invites are not allowed for this tenant.')
    }
  }
  return invite
}

export async function acceptPreparedInvite(
  repo: TenancyRepository,
  config: ResolvedConfig,
  invite: InviteRecord,
  user: AuthvoraUser,
  context: RequestContext,
  audit: (event: AuthvoraEvent, context: RequestContext) => Promise<void>,
  effects: TenantEffect[],
): Promise<{ events: AuthvoraEvent[]; role: TenantRole; isFounder: boolean }> {
  const iso = config.now().toISOString()
  const current = await repo.findInvite(invite.tenantId, invite.id)
  if (!current || current.status !== 'pending' || !hashesEqual(current.tokenHash, invite.tokenHash) || current.expiresAt <= iso) {
    throw new AuthvoraError('INVITE_INVALID', 'Invite is invalid.')
  }
  if (!sameEmail(current.email, user.email)) throw new AuthvoraError('INVITE_EMAIL_MISMATCH', 'Invite email does not match this account.')
  const tenant = await repo.findTenant(current.tenantId)
  if (!tenant) throw new AuthvoraError('TENANT_NOT_FOUND', 'Tenant not found.')
  const events: AuthvoraEvent[] = []
  const existing = await repo.findMember(tenant.id, user.id)
  let role: TenantRole = existing?.role ?? 'member'
  if (!existing) {
    await repo.insertMember({
      id: randomUUID(),
      tenantId: tenant.id,
      userId: user.id,
      role: 'member',
      createdAt: iso,
      updatedAt: iso,
    })
    role = 'member'
    const added = makeEvent('member.added', user.id, iso, { tenantId: tenant.id, targetUserId: user.id, inviteId: current.id })
    await remember(repo, audit, added, context, { targetUserId: user.id, targetEmail: user.email, inviteId: current.id })
    events.push(added)
    effects.push(async (hooks) => {
      if (hooks.onInviteAccepted) await hooks.onInviteAccepted({ tenantId: tenant.id, userId: user.id, role: 'member', inviteId: current.id })
    })
  }
  const accepted = await repo.markInvite(current.id, 'accepted', iso, { userId: user.id, acceptedAt: iso })
  if (!accepted) throw new AuthvoraError('INVITE_INVALID', 'Invite is invalid.')
  const event = makeEvent('invite.accepted', user.id, iso, { tenantId: tenant.id, inviteId: current.id, email: current.email, targetUserId: user.id })
  await remember(repo, audit, event, context, { targetUserId: user.id, targetEmail: user.email, inviteId: current.id })
  events.push(event)
  const isFounder = tenant.founderUserId === user.id
  return { events, role: isFounder ? 'owner' : role, isFounder }
}

export async function lookupTenantAccess(repo: TenancyRepository, userId: string, tenantId: string): Promise<Access> {
  const tenant = await repo.findTenant(tenantId)
  if (!tenant) return { kind: 'missing' }
  const member = await repo.findMember(tenantId, userId)
  const isFounder = tenant.founderUserId === userId
  if (!member && !isFounder) return { kind: 'denied' }
  const role: TenantRole = isFounder || member?.role === 'owner' ? 'owner' : 'member'
  return { kind: 'ok', role, isFounder, tenant }
}

export async function readActiveTenant(repo: TenancyRepository, userId: string, preferred: string | null): Promise<TenantPlacement> {
  if (preferred) {
    const access = await lookupTenantAccess(repo, userId, preferred)
    if (access.kind === 'ok') return { tenantId: preferred, role: access.role }
  }
  const earliest = await repo.earliestMembership(userId)
  if (earliest) {
    const access = await lookupTenantAccess(repo, userId, earliest.tenantId)
    if (access.kind === 'ok') return { tenantId: earliest.tenantId, role: access.role }
  }
  const founded = await repo.earliestFounded(userId)
  if (founded) return { tenantId: founded.id, role: 'owner' }
  return { tenantId: null, role: null }
}

export async function resolveSessionTenant(
  repo: TenancyRepository,
  config: ResolvedConfig,
  user: AuthvoraUser,
  hint: string | null,
): Promise<TenantPlacement> {
  if (!config.features.includes('tenancy')) return { tenantId: null, role: null }
  let preferred = hint
  if (config.hooks.resolveActiveTenant) {
    const picked = await config.hooks.resolveActiveTenant(user, hint)
    if (picked === null) return { tenantId: null, role: null }
    if (typeof picked === 'string' && picked.trim()) preferred = picked.trim()
  }
  await repo.repairFounderMemberships(user.id, config.now().toISOString())
  return readActiveTenant(repo, user.id, preferred)
}

export async function assertCanInvite(config: ResolvedConfig, tenantId: string, actor: TenantActor): Promise<void> {
  if (config.hooks.canInviteMembers) {
    const allowed = await config.hooks.canInviteMembers(tenantId, actor, { action: 'invite' })
    if (allowed !== true) throw new AuthvoraError('INVITE_NOT_ALLOWED', 'Invites are not allowed for this tenant.')
    return
  }
  if (actor.role !== 'owner') throw new AuthvoraError('TENANT_FORBIDDEN', 'Only an owner can invite members.')
}

export async function actorFor(repo: TenancyRepository, tenantId: string, userId: string): Promise<TenantActor> {
  const access = await lookupTenantAccess(repo, userId, tenantId)
  if (access.kind !== 'ok') return { userId, role: 'member', isFounder: false }
  return { userId, role: access.role, isFounder: access.isFounder }
}

export function makeEvent(event: AuthvoraEventName, userId: string, timestamp: string, extra: Partial<AuthvoraEvent> = {}): AuthvoraEvent {
  return {
    schemaVersion: 1,
    eventId: randomUUID(),
    event,
    timestamp,
    userId,
    ...extra,
  }
}

function sameEmail(left: string, right: string): boolean {
  return left.trim().toLowerCase() === right.trim().toLowerCase()
}

async function remember(
  repo: TenancyRepository,
  audit: (event: AuthvoraEvent, context: RequestContext) => Promise<void>,
  event: AuthvoraEvent,
  context: RequestContext,
  row: { targetUserId: string | null; targetEmail: string | null; inviteId: string | null },
): Promise<void> {
  if (event.tenantId) {
    await repo.insertMemberAudit({
      id: randomUUID(),
      tenantId: event.tenantId,
      actorUserId: event.userId,
      targetUserId: row.targetUserId,
      targetEmail: row.targetEmail,
      inviteId: row.inviteId,
      action: event.event,
      metadataJson: null,
      createdAt: event.timestamp,
    })
  }
  await audit(event, context)
}
