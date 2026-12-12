import { randomUUID } from 'node:crypto'
import type { AuthvoraStore } from '../storage/store.js'
import type { InviteRecord, InviteStatus, MembershipRecord, Tenant, TenantRole } from './types.js'

interface TenantRow {
  id: string
  founder_user_id: string
  name: string
  created_at: string
  updated_at: string
}

interface MemberRow {
  id: string
  tenant_id: string
  user_id: string
  role: string
  created_at: string
  updated_at: string
}

interface InviteRow {
  id: string
  tenant_id: string
  email: string
  token_hash: string
  status: string
  invited_by_user_id: string
  expires_at: string
  last_sent_at: string | null
  accepted_by_user_id: string | null
  accepted_at: string | null
  created_at: string
  updated_at: string
}

export interface MemberProfile extends MembershipRecord {
  email: string
  firstName: string | null
  lastName: string | null
}

export class TenancyRepository {
  constructor(private readonly store: AuthvoraStore) {}

  transaction<T>(fn: () => Promise<T>): Promise<T> {
    return this.store.db.transaction(fn)
  }

  async insertTenant(tenant: Tenant): Promise<void> {
    await this.store.db.run(
      'INSERT INTO authvora_tenants (id, founder_user_id, name, created_at, updated_at) VALUES (?, ?, ?, ?, ?)',
      [tenant.id, tenant.founderUserId, tenant.name, tenant.createdAt, tenant.updatedAt],
    )
  }

  async updateTenantName(id: string, name: string, updatedAt: string): Promise<void> {
    await this.store.db.run('UPDATE authvora_tenants SET name = ?, updated_at = ? WHERE id = ?', [name, updatedAt, id])
  }

  async updateFounder(id: string, founderUserId: string, updatedAt: string): Promise<void> {
    await this.store.db.run('UPDATE authvora_tenants SET founder_user_id = ?, updated_at = ? WHERE id = ?', [founderUserId, updatedAt, id])
  }

  async findTenant(id: string): Promise<Tenant | undefined> {
    const row = await this.store.db.get<TenantRow>('SELECT id, founder_user_id, name, created_at, updated_at FROM authvora_tenants WHERE id = ?', [id])
    return row ? mapTenant(row) : undefined
  }

  async earliestFounded(userId: string): Promise<Tenant | undefined> {
    const row = await this.store.db.get<TenantRow>(
      'SELECT id, founder_user_id, name, created_at, updated_at FROM authvora_tenants WHERE founder_user_id = ? ORDER BY created_at ASC LIMIT 1',
      [userId],
    )
    return row ? mapTenant(row) : undefined
  }

  async listFounded(userId: string): Promise<Tenant[]> {
    const rows = await this.store.db.all<TenantRow>(
      'SELECT id, founder_user_id, name, created_at, updated_at FROM authvora_tenants WHERE founder_user_id = ? ORDER BY created_at ASC',
      [userId],
    )
    return rows.map((row) => mapTenant(row))
  }

  async countOtherMembers(tenantId: string, userId: string): Promise<number> {
    const row = await this.store.db.get<{ n: number | string }>('SELECT COUNT(*) AS n FROM authvora_tenant_members WHERE tenant_id = ? AND user_id <> ?', [
      tenantId,
      userId,
    ])
    return Number(row?.n ?? 0)
  }

  async deleteTenant(id: string): Promise<void> {
    await this.store.db.run('DELETE FROM authvora_tenants WHERE id = ?', [id])
  }

  async insertMember(member: MembershipRecord): Promise<void> {
    await this.store.db.run(
      'INSERT INTO authvora_tenant_members (id, tenant_id, user_id, role, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)',
      [member.id, member.tenantId, member.userId, member.role, member.createdAt, member.updatedAt],
    )
  }

  async findMember(tenantId: string, userId: string): Promise<MembershipRecord | undefined> {
    const row = await this.store.db.get<MemberRow>(
      'SELECT id, tenant_id, user_id, role, created_at, updated_at FROM authvora_tenant_members WHERE tenant_id = ? AND user_id = ?',
      [tenantId, userId],
    )
    return row ? mapMember(row) : undefined
  }

  async earliestMembership(userId: string): Promise<MembershipRecord | undefined> {
    const row = await this.store.db.get<MemberRow>(
      'SELECT id, tenant_id, user_id, role, created_at, updated_at FROM authvora_tenant_members WHERE user_id = ? ORDER BY created_at ASC LIMIT 1',
      [userId],
    )
    return row ? mapMember(row) : undefined
  }

  async updateMemberRole(id: string, role: TenantRole, updatedAt: string): Promise<void> {
    await this.store.db.run('UPDATE authvora_tenant_members SET role = ?, updated_at = ? WHERE id = ?', [role, updatedAt, id])
  }

  async deleteMember(id: string): Promise<boolean> {
    const result = await this.store.db.run('DELETE FROM authvora_tenant_members WHERE id = ?', [id])
    return result.changes === 1
  }

  async listMembers(tenantId: string): Promise<MemberProfile[]> {
    const rows = await this.store.db.all<MemberRow & { email: string; first_name: string | null; last_name: string | null }>(
      `SELECT m.id, m.tenant_id, m.user_id, m.role, m.created_at, m.updated_at, u.email, u.first_name, u.last_name
       FROM authvora_tenant_members m
       JOIN authvora_users u ON u.id = m.user_id
       WHERE m.tenant_id = ?
       ORDER BY m.created_at ASC`,
      [tenantId],
    )
    return rows.map((row) => ({
      ...mapMember(row),
      email: String(row.email),
      firstName: text(row.first_name),
      lastName: text(row.last_name),
    }))
  }

  async listTenantsForUser(userId: string): Promise<Array<{ tenant: Tenant; role: TenantRole }>> {
    const rows = await this.store.db.all<TenantRow & { member_role: string }>(
      `SELECT t.id, t.founder_user_id, t.name, t.created_at, t.updated_at, m.role AS member_role
       FROM authvora_tenant_members m
       JOIN authvora_tenants t ON t.id = m.tenant_id
       WHERE m.user_id = ?
       ORDER BY t.created_at ASC`,
      [userId],
    )
    return rows.map((row) => ({ tenant: mapTenant(row), role: roleOf(row.member_role) }))
  }

  async repairFounderMemberships(userId: string, iso: string): Promise<void> {
    const rows = await this.store.db.all<{ id: string }>(
      `SELECT t.id FROM authvora_tenants t
       WHERE t.founder_user_id = ?
         AND NOT EXISTS (
           SELECT 1 FROM authvora_tenant_members m WHERE m.tenant_id = t.id AND m.user_id = ?
         )`,
      [userId, userId],
    )
    for (const row of rows) {
      try {
        await this.insertMember({
          id: randomUUID(),
          tenantId: String(row.id),
          userId,
          role: 'owner',
          createdAt: iso,
          updatedAt: iso,
        })
      } catch (error) {
        if (!/unique|duplicate/i.test(error instanceof Error ? error.message : String(error))) throw error
      }
    }
  }

  async findUserByEmail(email: string): Promise<{ id: string; email: string } | undefined> {
    const row = await this.store.db.get<{ id: string; email: string }>('SELECT id, email FROM authvora_users WHERE email = ?', [email])
    if (!row) return undefined
    return { id: String(row.id), email: String(row.email) }
  }

  async insertInvite(invite: InviteRecord): Promise<void> {
    await this.store.db.run(
      `INSERT INTO authvora_tenant_invites (
        id, tenant_id, email, token_hash, status, invited_by_user_id, expires_at, last_sent_at,
        accepted_by_user_id, accepted_at, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        invite.id,
        invite.tenantId,
        invite.email,
        invite.tokenHash,
        invite.status,
        invite.invitedByUserId,
        invite.expiresAt,
        invite.lastSentAt,
        invite.acceptedByUserId,
        invite.acceptedAt,
        invite.createdAt,
        invite.updatedAt,
      ],
    )
  }

  async refreshInvite(invite: InviteRecord): Promise<void> {
    await this.store.db.run(
      `UPDATE authvora_tenant_invites
       SET token_hash = ?, status = 'pending', invited_by_user_id = ?, expires_at = ?, last_sent_at = ?,
           accepted_by_user_id = NULL, accepted_at = NULL, updated_at = ?
       WHERE id = ? AND tenant_id = ?`,
      [invite.tokenHash, invite.invitedByUserId, invite.expiresAt, invite.lastSentAt, invite.updatedAt, invite.id, invite.tenantId],
    )
  }

  async findInviteByEmail(tenantId: string, email: string): Promise<InviteRecord | undefined> {
    const row = await this.store.db.get<InviteRow>(
      'SELECT * FROM authvora_tenant_invites WHERE tenant_id = ? AND email = ?',
      [tenantId, email],
    )
    return row ? mapInvite(row) : undefined
  }

  async findInviteByHash(tokenHash: string): Promise<InviteRecord | undefined> {
    const row = await this.store.db.get<InviteRow>('SELECT * FROM authvora_tenant_invites WHERE token_hash = ?', [tokenHash])
    return row ? mapInvite(row) : undefined
  }

  async findInvite(tenantId: string, inviteId: string): Promise<InviteRecord | undefined> {
    const row = await this.store.db.get<InviteRow>('SELECT * FROM authvora_tenant_invites WHERE tenant_id = ? AND id = ?', [tenantId, inviteId])
    return row ? mapInvite(row) : undefined
  }

  async listInvites(tenantId: string): Promise<InviteRecord[]> {
    const rows = await this.store.db.all<InviteRow>(
      `SELECT * FROM authvora_tenant_invites WHERE tenant_id = ? AND status = 'pending' ORDER BY created_at DESC`,
      [tenantId],
    )
    return rows.map((row) => mapInvite(row))
  }

  async markInvite(
    id: string,
    status: InviteStatus,
    updatedAt: string,
    accepted?: { userId: string; acceptedAt: string },
  ): Promise<boolean> {
    const result = accepted
      ? await this.store.db.run(
          `UPDATE authvora_tenant_invites
           SET status = ?, accepted_by_user_id = ?, accepted_at = ?, updated_at = ?
           WHERE id = ? AND status = 'pending'`,
          [status, accepted.userId, accepted.acceptedAt, updatedAt, id],
        )
      : await this.store.db.run(
          `UPDATE authvora_tenant_invites SET status = ?, updated_at = ? WHERE id = ? AND status = 'pending'`,
          [status, updatedAt, id],
        )
    return result.changes === 1
  }

  async replaceInviteToken(id: string, tokenHash: string, expiresAt: string, invitedByUserId: string, updatedAt: string): Promise<boolean> {
    const result = await this.store.db.run(
      `UPDATE authvora_tenant_invites
       SET token_hash = ?, expires_at = ?, last_sent_at = ?, invited_by_user_id = ?, updated_at = ?
       WHERE id = ? AND status = 'pending'`,
      [tokenHash, expiresAt, updatedAt, invitedByUserId, updatedAt, id],
    )
    return result.changes === 1
  }

  async insertMemberAudit(entry: {
    id: string
    tenantId: string
    actorUserId: string
    targetUserId: string | null
    targetEmail: string | null
    inviteId: string | null
    action: string
    metadataJson: string | null
    createdAt: string
  }): Promise<void> {
    await this.store.db.run(
      `INSERT INTO authvora_tenant_member_audit (
        id, tenant_id, actor_user_id, target_user_id, target_email, invite_id, action, metadata_json, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        entry.id,
        entry.tenantId,
        entry.actorUserId,
        entry.targetUserId,
        entry.targetEmail,
        entry.inviteId,
        entry.action,
        entry.metadataJson,
        entry.createdAt,
      ],
    )
  }
}

function mapTenant(row: TenantRow): Tenant {
  return {
    id: String(row.id),
    name: String(row.name),
    founderUserId: String(row.founder_user_id),
    createdAt: String(row.created_at),
    updatedAt: String(row.updated_at),
  }
}

function mapMember(row: MemberRow): MembershipRecord {
  return {
    id: String(row.id),
    tenantId: String(row.tenant_id),
    userId: String(row.user_id),
    role: roleOf(row.role),
    createdAt: String(row.created_at),
    updatedAt: String(row.updated_at),
  }
}

function mapInvite(row: InviteRow): InviteRecord {
  return {
    id: String(row.id),
    tenantId: String(row.tenant_id),
    email: String(row.email),
    tokenHash: String(row.token_hash),
    status: statusOf(row.status),
    invitedByUserId: String(row.invited_by_user_id),
    expiresAt: String(row.expires_at),
    lastSentAt: text(row.last_sent_at),
    acceptedByUserId: text(row.accepted_by_user_id),
    acceptedAt: text(row.accepted_at),
    createdAt: String(row.created_at),
    updatedAt: String(row.updated_at),
  }
}

function roleOf(value: unknown): TenantRole {
  return value === 'owner' ? 'owner' : 'member'
}

function statusOf(value: unknown): InviteStatus {
  if (value === 'accepted' || value === 'revoked' || value === 'expired' || value === 'pending') return value
  return 'pending'
}

function text(value: unknown): string | null {
  if (value === undefined || value === null) return null
  const next = String(value)
  return next.length > 0 ? next : null
}
