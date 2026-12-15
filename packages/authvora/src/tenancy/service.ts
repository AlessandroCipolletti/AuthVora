import { randomBytes, randomUUID } from 'node:crypto'
import type { ResolvedConfig } from '../config.js'
import { AuthvoraError, isAuthvoraError, sanitizeDbError } from '../errors.js'
import { hashToken } from '../identity/jwt.js'
import type { AuthvoraEvent, AuthvoraUser, RequestContext } from '../identity/types.js'
import { IdentityRepository } from '../identity/repository.js'
import type { IdentityService } from '../identity/service.js'
import { deliverMail } from '../mail/deliver.js'
import type { AuthvoraStore } from '../storage/store.js'
import {
  acceptPreparedInvite,
  actorFor,
  assertCanInvite,
  INVITE_TTL_MS,
  lookupTenantAccess,
  makeEvent,
  prepareInvite,
  type TenantEffect,
} from './lifecycle.js'
import { TenancyRepository } from './repository.js'
import { cleanInviteToken, cleanRole, cleanTenantName, normalizeEmail, requireId, requireTenantId } from './text.js'
import type { InviteRecord, Tenant, TenantAccess, TenantInvite, TenantInviteCreated, TenantMember, TenantSummary } from './types.js'

export class TenancyService {
  private readonly repo: TenancyRepository
  private readonly users: IdentityRepository

  constructor(
    store: AuthvoraStore,
    private readonly config: ResolvedConfig,
    private readonly identity: IdentityService,
  ) {
    this.repo = new TenancyRepository(store)
    this.users = new IdentityRepository(store)
  }

  async list(accessToken: string): Promise<{ tenants: TenantSummary[] }> {
    try {
      return await this.#list(accessToken)
    } catch (error) {
      rethrowTenancy(error)
    }
  }

  async create(accessToken: string, input: { name?: unknown }, context: RequestContext = {}): Promise<{ tenant: Tenant }> {
    try {
      return await this.#create(accessToken, input, context)
    } catch (error) {
      rethrowTenancy(error)
    }
  }

  async get(accessToken: string, tenantId: string): Promise<TenantAccess> {
    try {
      return await this.#get(accessToken, tenantId)
    } catch (error) {
      rethrowTenancy(error)
    }
  }

  async rename(accessToken: string, tenantId: string, input: { name?: unknown }, context: RequestContext = {}): Promise<TenantAccess> {
    try {
      return await this.#rename(accessToken, tenantId, input, context)
    } catch (error) {
      rethrowTenancy(error)
    }
  }

  async members(accessToken: string, tenantId: string): Promise<{ members: TenantMember[]; invites: TenantInvite[] }> {
    try {
      return await this.#members(accessToken, tenantId)
    } catch (error) {
      rethrowTenancy(error)
    }
  }

  async setRole(accessToken: string, tenantId: string, userId: string, role: unknown, context: RequestContext = {}): Promise<{ member: TenantMember }> {
    try {
      return await this.#setRole(accessToken, tenantId, userId, role, context)
    } catch (error) {
      rethrowTenancy(error)
    }
  }

  async removeMember(accessToken: string, tenantId: string, userId: string, context: RequestContext = {}): Promise<{ ok: true }> {
    try {
      return await this.#removeMember(accessToken, tenantId, userId, context)
    } catch (error) {
      rethrowTenancy(error)
    }
  }

  async invite(accessToken: string, tenantId: string, input: { email?: unknown }, context: RequestContext = {}): Promise<TenantInviteCreated> {
    try {
      return await this.#invite(accessToken, tenantId, input, context)
    } catch (error) {
      rethrowTenancy(error)
    }
  }

  async resendInvite(accessToken: string, tenantId: string, inviteId: string, context: RequestContext = {}): Promise<TenantInviteCreated> {
    try {
      return await this.#resend(accessToken, tenantId, inviteId, context)
    } catch (error) {
      rethrowTenancy(error)
    }
  }

  async revokeInvite(accessToken: string, tenantId: string, inviteId: string, context: RequestContext = {}): Promise<{ ok: true }> {
    try {
      return await this.#revoke(accessToken, tenantId, inviteId, context)
    } catch (error) {
      rethrowTenancy(error)
    }
  }

  /**
   * Commits the membership as member and returns a flush for the host hook.
   * The client runs flush after its queue releases, then reads access again.
   * The hook may call setRole. Invites are still stored as member.
   */
  async stageAccept(
    accessToken: string,
    token: unknown,
    context: RequestContext = {},
  ): Promise<{ tenantId: string; flush: () => Promise<void> }> {
    try {
      return await this.#stageAccept(accessToken, token, context)
    } catch (error) {
      rethrowTenancy(error)
    }
  }

  async transferFounder(accessToken: string, tenantId: string, input: { userId?: unknown }, context: RequestContext = {}): Promise<TenantAccess> {
    try {
      return await this.#transfer(accessToken, tenantId, input, context)
    } catch (error) {
      rethrowTenancy(error)
    }
  }

  async #list(accessToken: string): Promise<{ tenants: TenantSummary[] }> {
    this.#assertEnabled()
    const verified = await this.identity.verifyAccess(accessToken)
    const iso = this.config.now().toISOString()
    await this.repo.repairFounderMemberships(verified.user.id, iso)
    const rows = await this.repo.listTenantsForUser(verified.user.id)
    return {
      tenants: rows.map((row) => ({
        id: row.tenant.id,
        name: row.tenant.name,
        founderUserId: row.tenant.founderUserId,
        role: row.tenant.founderUserId === verified.user.id ? 'owner' : row.role,
        isFounder: row.tenant.founderUserId === verified.user.id,
        createdAt: row.tenant.createdAt,
        updatedAt: row.tenant.updatedAt,
      })),
    }
  }

  async #create(accessToken: string, input: { name?: unknown }, context: RequestContext): Promise<{ tenant: Tenant }> {
    this.#assertEnabled()
    const name = cleanTenantName(input?.name)
    const verified = await this.identity.verifyAccess(accessToken)
    const iso = this.config.now().toISOString()
    const tenant: Tenant = {
      id: randomUUID(),
      name,
      founderUserId: verified.user.id,
      createdAt: iso,
      updatedAt: iso,
    }
    const events: AuthvoraEvent[] = []
    const effects: TenantEffect[] = []
    await this.repo.transaction(async () => {
      await this.repo.insertTenant(tenant)
      await this.repo.insertMember({
        id: randomUUID(),
        tenantId: tenant.id,
        userId: verified.user.id,
        role: 'owner',
        createdAt: iso,
        updatedAt: iso,
      })
      const created = makeEvent('tenant.created', verified.user.id, iso, { tenantId: tenant.id })
      const added = makeEvent('member.added', verified.user.id, iso, { tenantId: tenant.id, targetUserId: verified.user.id })
      await this.#keep(created, context, verified.user.id, verified.user.email, null)
      await this.#keep(added, context, verified.user.id, verified.user.email, null)
      events.push(created, added)
      effects.push(async (hooks) => {
        if (hooks.onTenantCreated) await hooks.onTenantCreated(tenant)
      })
    })
    await this.#finish(events, effects)
    return { tenant }
  }

  async #get(accessToken: string, tenantId: string): Promise<TenantAccess> {
    const { actor, access } = await this.#ownerOrMember(accessToken, tenantId)
    let canInviteMembers = false
    try {
      await assertCanInvite(this.config, access.tenant.id, actor)
      canInviteMembers = true
    } catch (error) {
      if (!isAuthvoraError(error) || (error.code !== 'INVITE_NOT_ALLOWED' && error.code !== 'TENANT_FORBIDDEN')) throw error
    }
    return { tenant: access.tenant, role: access.role, isFounder: access.isFounder, canInviteMembers }
  }

  async #rename(accessToken: string, tenantId: string, input: { name?: unknown }, context: RequestContext): Promise<TenantAccess> {
    const name = cleanTenantName(input?.name)
    const { verified, access } = await this.#owner(accessToken, tenantId, 'Only an owner can rename this tenant.')
    const iso = this.config.now().toISOString()
    const events: AuthvoraEvent[] = []
    if (access.tenant.name !== name) {
      await this.repo.transaction(async () => {
        await this.repo.updateTenantName(access.tenant.id, name, iso)
        const event = makeEvent('tenant.renamed', verified.user.id, iso, { tenantId: access.tenant.id })
        await this.#keep(event, context, null, null, null)
        events.push(event)
      })
      await this.#finish(events, [])
    }
    return this.#get(accessToken, access.tenant.id)
  }

  async #members(accessToken: string, tenantId: string): Promise<{ members: TenantMember[]; invites: TenantInvite[] }> {
    const { access } = await this.#ownerOrMember(accessToken, tenantId)
    const iso = this.config.now().toISOString()
    const members = await this.repo.listMembers(access.tenant.id)
    const invites = await this.repo.listInvites(access.tenant.id)
    return {
      members: members.map((member) => ({
        id: member.id,
        tenantId: member.tenantId,
        userId: member.userId,
        email: member.email,
        firstName: member.firstName,
        lastName: member.lastName,
        role: access.tenant.founderUserId === member.userId ? 'owner' : member.role,
        createdAt: member.createdAt,
      })),
      invites: invites.map((invite) => toInvite(invite, iso)),
    }
  }

  async #setRole(accessToken: string, tenantId: string, userId: string, role: unknown, context: RequestContext): Promise<{ member: TenantMember }> {
    const next = cleanRole(role)
    const targetId = requireId(userId, 'User id')
    const { verified, access } = await this.#owner(accessToken, tenantId, 'Only an owner can change roles.')
    if (access.tenant.founderUserId === targetId && next !== 'owner') {
      throw new AuthvoraError('TENANT_FORBIDDEN', 'The founder stays an owner.')
    }
    const member = await this.repo.findMember(access.tenant.id, targetId)
    if (!member) throw new AuthvoraError('INVALID_INPUT', 'Member not found.')
    const iso = this.config.now().toISOString()
    if (member.role !== next) {
      const events: AuthvoraEvent[] = []
      await this.repo.transaction(async () => {
        await this.repo.updateMemberRole(member.id, next, iso)
        const event = makeEvent('member.role_changed', verified.user.id, iso, { tenantId: access.tenant.id, targetUserId: targetId })
        await this.#keep(event, context, targetId, null, null)
        events.push(event)
      })
      await this.#finish(events, [])
    }
    const page = await this.#members(accessToken, access.tenant.id)
    const updated = page.members.find((item) => item.userId === targetId)
    if (!updated) throw new AuthvoraError('INVALID_INPUT', 'Member not found.')
    return { member: updated }
  }

  async #removeMember(accessToken: string, tenantId: string, userId: string, context: RequestContext): Promise<{ ok: true }> {
    const targetId = requireId(userId, 'User id')
    const { verified, access } = await this.#owner(accessToken, tenantId, 'Only an owner can remove members.')
    const member = await this.repo.findMember(access.tenant.id, targetId)
    if (!member) throw new AuthvoraError('INVALID_INPUT', 'Member not found.')
    if (member.role === 'owner' || access.tenant.founderUserId === targetId) {
      throw new AuthvoraError('CANNOT_REMOVE_OWNER', 'An owner cannot be removed.')
    }
    const iso = this.config.now().toISOString()
    const events: AuthvoraEvent[] = []
    const effects: TenantEffect[] = []
    await this.repo.transaction(async () => {
      const removed = await this.repo.deleteMember(member.id)
      if (!removed) throw new AuthvoraError('INVALID_INPUT', 'Member not found.')
      const event = makeEvent('member.removed', verified.user.id, iso, { tenantId: access.tenant.id, targetUserId: targetId })
      await this.#keep(event, context, targetId, null, null)
      events.push(event)
      effects.push(async (hooks) => {
        if (hooks.onMemberRemoved) await hooks.onMemberRemoved({ tenantId: access.tenant.id, userId: targetId })
      })
    })
    await this.#finish(events, effects)
    return { ok: true }
  }

  async #invite(accessToken: string, tenantId: string, input: { email?: unknown }, context: RequestContext): Promise<TenantInviteCreated> {
    const email = normalizeEmail(input?.email)
    if (!email) throw new AuthvoraError('INVALID_INPUT', 'Email is invalid.')
    const { verified, access } = await this.#ownerOrMember(accessToken, tenantId)
    const actor = { userId: verified.user.id, role: access.role, isFounder: access.isFounder }
    await assertCanInvite(this.config, access.tenant.id, actor)
    if (email === verified.user.email) throw new AuthvoraError('INVALID_INPUT', 'You cannot invite yourself.')
    const existingUser = await this.repo.findUserByEmail(email)
    if (existingUser && (await this.repo.findMember(access.tenant.id, existingUser.id))) {
      throw new AuthvoraError('ALREADY_MEMBER', 'That person is already a member.')
    }
    return this.#storeInvite(verified.user, access.tenant, email, context, false)
  }

  async #resend(accessToken: string, tenantId: string, inviteId: string, context: RequestContext): Promise<TenantInviteCreated> {
    const id = requireId(inviteId, 'Invite id')
    const { verified, access } = await this.#ownerOrMember(accessToken, tenantId)
    await assertCanInvite(this.config, access.tenant.id, { userId: verified.user.id, role: access.role, isFounder: access.isFounder })
    const invite = await this.repo.findInvite(access.tenant.id, id)
    if (!invite || invite.status !== 'pending') throw new AuthvoraError('INVITE_INVALID', 'Invite is invalid.')
    const existingUser = await this.repo.findUserByEmail(invite.email)
    if (existingUser && (await this.repo.findMember(access.tenant.id, existingUser.id))) {
      throw new AuthvoraError('ALREADY_MEMBER', 'That person is already a member.')
    }
    return this.#storeInvite(verified.user, access.tenant, invite.email, context, true)
  }

  async #revoke(accessToken: string, tenantId: string, inviteId: string, context: RequestContext): Promise<{ ok: true }> {
    const id = requireId(inviteId, 'Invite id')
    const { verified, access } = await this.#owner(accessToken, tenantId, 'Only an owner can revoke an invite.')
    const invite = await this.repo.findInvite(access.tenant.id, id)
    if (!invite || invite.status !== 'pending') throw new AuthvoraError('INVITE_INVALID', 'Invite is invalid.')
    const iso = this.config.now().toISOString()
    const events: AuthvoraEvent[] = []
    await this.repo.transaction(async () => {
      const revoked = await this.repo.markInvite(invite.id, 'revoked', iso)
      if (!revoked) throw new AuthvoraError('INVITE_INVALID', 'Invite is invalid.')
      const event = makeEvent('invite.revoked', verified.user.id, iso, { tenantId: access.tenant.id, inviteId: invite.id, email: invite.email })
      await this.#keep(event, context, null, invite.email, invite.id)
      events.push(event)
    })
    await this.#finish(events, [])
    return { ok: true }
  }

  async #stageAccept(
    accessToken: string,
    token: unknown,
    context: RequestContext,
  ): Promise<{ tenantId: string; flush: () => Promise<void> }> {
    this.#assertEnabled()
    const raw = cleanInviteToken(token)
    if (!raw) throw new AuthvoraError('INVITE_INVALID', 'Invite is invalid.')
    const verified = await this.identity.verifyAccess(accessToken)
    const tokenHash = hashToken(raw)
    const invite = await prepareInvite(this.repo, this.config, tokenHash, verified.user.email, tokenHash)
    const events: AuthvoraEvent[] = []
    const effects: TenantEffect[] = []
    await this.repo.transaction(async () => {
      const accepted = await acceptPreparedInvite(this.repo, this.config, invite, verified.user, context, (event, ctx) => this.users.audit(event, ctx), effects)
      events.push(...accepted.events)
    })
    return {
      tenantId: invite.tenantId,
      flush: () => this.#finish(events, effects),
    }
  }

  async #transfer(accessToken: string, tenantId: string, input: { userId?: unknown }, context: RequestContext): Promise<TenantAccess> {
    const targetId = requireId(input?.userId, 'User id')
    const { verified, access } = await this.#ownerOrMember(accessToken, tenantId)
    if (access.tenant.founderUserId !== verified.user.id) {
      throw new AuthvoraError('TENANT_FORBIDDEN', 'Only the founder can transfer this tenant.')
    }
    if (targetId === verified.user.id) throw new AuthvoraError('INVALID_INPUT', 'Choose another member.')
    const member = await this.repo.findMember(access.tenant.id, targetId)
    if (!member) throw new AuthvoraError('INVALID_INPUT', 'That user is not a member.')
    const iso = this.config.now().toISOString()
    const events: AuthvoraEvent[] = []
    const effects: TenantEffect[] = []
    await this.repo.transaction(async () => {
      await this.repo.updateFounder(access.tenant.id, targetId, iso)
      if (member.role !== 'owner') {
        await this.repo.updateMemberRole(member.id, 'owner', iso)
        const changed = makeEvent('member.role_changed', verified.user.id, iso, { tenantId: access.tenant.id, targetUserId: targetId, reason: 'founder_transfer' })
        await this.#keep(changed, context, targetId, null, null)
        events.push(changed)
      }
      const event = makeEvent('tenant.founder_transferred', verified.user.id, iso, { tenantId: access.tenant.id, targetUserId: targetId })
      await this.#keep(event, context, targetId, null, null)
      events.push(event)
      effects.push(async (hooks) => {
        if (hooks.onFounderTransferred) {
          await hooks.onFounderTransferred({ tenantId: access.tenant.id, fromUserId: verified.user.id, toUserId: targetId })
        }
      })
    })
    await this.#finish(events, effects)
    return this.#get(accessToken, access.tenant.id)
  }

  async #storeInvite(inviter: AuthvoraUser, tenant: Tenant, email: string, context: RequestContext, resend: boolean): Promise<TenantInviteCreated> {
    const iso = this.config.now().toISOString()
    const expiresAt = new Date(this.config.now().getTime() + INVITE_TTL_MS).toISOString()
    const token = randomBytes(32).toString('base64url')
    const tokenHash = hashToken(token)
    const events: AuthvoraEvent[] = []
    let inviteId = ''
    await this.repo.transaction(async () => {
      const prior = await this.repo.findInviteByEmail(tenant.id, email)
      if (prior) {
        const next: InviteRecord = {
          ...prior,
          tokenHash,
          status: 'pending',
          invitedByUserId: inviter.id,
          expiresAt,
          lastSentAt: iso,
          acceptedByUserId: null,
          acceptedAt: null,
          updatedAt: iso,
        }
        await this.repo.refreshInvite(next)
        inviteId = prior.id
      } else {
        inviteId = randomUUID()
        await this.repo.insertInvite({
          id: inviteId,
          tenantId: tenant.id,
          email,
          tokenHash,
          status: 'pending',
          invitedByUserId: inviter.id,
          expiresAt,
          lastSentAt: iso,
          acceptedByUserId: null,
          acceptedAt: null,
          createdAt: iso,
          updatedAt: iso,
        })
      }
      await this.#deliver(inviter, email, token, expiresAt, tenant.name)
      const event = makeEvent('invite.created', inviter.id, iso, {
        tenantId: tenant.id,
        inviteId,
        email,
        ...(resend ? { reason: 'resend' } : {}),
      })
      await this.#keep(event, context, null, email, inviteId)
      events.push(event)
    })
    await this.#finish(events, [])
    const stored = await this.repo.findInvite(tenant.id, inviteId)
    if (!stored) throw new AuthvoraError('INVITE_INVALID', 'Invite is invalid.')
    return { invite: toInvite(stored, iso), token }
  }

  async #deliver(inviter: AuthvoraUser, email: string, token: string, expiresAt: string, tenantName: string): Promise<void> {
    if (!this.config.logAuthEmailsToConsole && typeof this.config.hooks.sendMail !== 'function') return
    await deliverMail(this.config, {
      type: 'tenant_invite',
      to: email,
      locale: inviter.preferredLanguage,
      data: {
        firstName: inviter.firstName,
        lastName: inviter.lastName,
        token,
        expiresAt,
        tenantName,
      },
    })
  }

  async #ownerOrMember(accessToken: string, tenantId: string) {
    this.#assertEnabled()
    const id = requireTenantId(tenantId)
    const verified = await this.identity.verifyAccess(accessToken)
    await this.repo.repairFounderMemberships(verified.user.id, this.config.now().toISOString())
    const access = await lookupTenantAccess(this.repo, verified.user.id, id)
    if (access.kind === 'missing') throw new AuthvoraError('TENANT_NOT_FOUND', 'Tenant not found.')
    if (access.kind === 'denied') throw new AuthvoraError('TENANT_FORBIDDEN', 'You do not have access to this tenant.')
    const actor = await actorFor(this.repo, id, verified.user.id)
    return { verified, access, actor }
  }

  async #owner(accessToken: string, tenantId: string, message: string) {
    const loaded = await this.#ownerOrMember(accessToken, tenantId)
    if (loaded.access.role !== 'owner') throw new AuthvoraError('TENANT_FORBIDDEN', message)
    return loaded
  }

  async #keep(event: AuthvoraEvent, context: RequestContext, targetUserId: string | null, targetEmail: string | null, inviteId: string | null): Promise<void> {
    if (event.tenantId) {
      await this.repo.insertMemberAudit({
        id: randomUUID(),
        tenantId: event.tenantId,
        actorUserId: event.userId,
        targetUserId,
        targetEmail,
        inviteId,
        action: event.event,
        metadataJson: null,
        createdAt: event.timestamp,
      })
    }
    await this.users.audit(event, context)
  }

  async #finish(events: AuthvoraEvent[], effects: TenantEffect[]): Promise<void> {
    if (this.config.hooks.onEvent) {
      for (const event of events) await this.config.hooks.onEvent(event)
    }
    for (const effect of effects) await effect(this.config.hooks)
  }

  #assertEnabled(): void {
    if (!this.config.features.includes('tenancy')) throw new AuthvoraError('FEATURE_DISABLED', 'Feature tenancy is not enabled.')
  }
}

function toInvite(invite: InviteRecord, nowIso: string): TenantInvite {
  const status = invite.status === 'pending' && invite.expiresAt <= nowIso ? 'expired' : invite.status
  return {
    id: invite.id,
    tenantId: invite.tenantId,
    email: invite.email,
    status,
    invitedByUserId: invite.invitedByUserId,
    expiresAt: invite.expiresAt,
    createdAt: invite.createdAt,
  }
}

function rethrowTenancy(error: unknown): never {
  if (isAuthvoraError(error)) throw error
  const message = error instanceof Error ? error.message : String(error)
  if (/no such table|does not exist|doesn't exist/i.test(message) && /authvora_/i.test(message)) {
    throw new AuthvoraError('MIGRATIONS_PENDING', 'Run migrate before using identity methods.')
  }
  if (/unique|duplicate/i.test(message) && /invite/i.test(message)) {
    throw new AuthvoraError('INVITE_INVALID', 'Invite could not be saved.')
  }
  if (/unique|duplicate/i.test(message)) {
    throw new AuthvoraError('ALREADY_MEMBER', 'That person is already a member.')
  }
  throw sanitizeDbError(error)
}
