import type { ResolvedConfig } from '../config.js'
import { AuthvoraError, isAuthvoraError, sanitizeDbError } from '../errors.js'
import type { AuthvoraEvent, AuthvoraUser, RequestContext } from '../identity/types.js'
import { IdentityRepository } from '../identity/repository.js'
import type { IdentityService } from '../identity/service.js'
import { readTableNames } from '../storage/migrations.js'
import type { AuthvoraStore } from '../storage/store.js'
import { makeEvent } from '../tenancy/lifecycle.js'
import { TenancyRepository } from '../tenancy/repository.js'
import { requireId } from '../tenancy/text.js'
import type { AdminUserPage, GdprExport, GdprIdentity } from './types.js'

const TRANSFER_FIRST = 'Transfer the founder role before deleting this account.'

export class AccountService {
  private readonly users: IdentityRepository
  private readonly tenants: TenancyRepository

  constructor(
    private readonly store: AuthvoraStore,
    private readonly config: ResolvedConfig,
    private readonly identity: IdentityService,
  ) {
    this.users = new IdentityRepository(store)
    this.tenants = new TenancyRepository(store)
  }

  async disable(userId: string, context: RequestContext = {}): Promise<{ ok: true }> {
    const finish = await this.#guard(() => this.#flag(userId, context, 'disabled'))
    await finish()
    return { ok: true }
  }

  async blacklist(userId: string, context: RequestContext = {}): Promise<{ ok: true }> {
    const finish = await this.#guard(() => this.#flag(userId, context, 'blacklist'))
    await finish()
    return { ok: true }
  }

  async softDelete(userId: string, context: RequestContext = {}): Promise<{ ok: true }> {
    const finish = await this.#guard(() => this.#softDelete(userId, context))
    await finish()
    return { ok: true }
  }

  async hardDelete(userId: string, context: RequestContext = {}): Promise<{ ok: true }> {
    const finish = await this.#guard(() => this.#hardDelete(userId, context))
    await finish()
    return { ok: true }
  }

  async exportGdpr(userId: string): Promise<GdprExport> {
    try {
      this.#require('account-lifecycle')
      const id = requireId(userId, 'User id')
      const user = await this.users.findUserById(id)
      if (!user) throw new AuthvoraError('USER_NOT_FOUND', 'User not found.')
      const sessions = await this.users.listForUser(id)
      const identities = await this.#identities(id)
      const emailChange = await this.#emailChange(id)
      return { user, sessions, identities, emailChange }
    } catch (error) {
      rethrowAccount(error)
    }
  }

  async searchUsers(accessToken: string, input: { q?: unknown; cursor?: unknown; limit?: unknown } = {}): Promise<AdminUserPage> {
    try {
      await this.#admin(accessToken)
      const q = cleanQuery(input.q)
      const limit = cleanLimit(input.limit)
      if (!q) return { users: [], nextCursor: null }
      const cursor = input.cursor === undefined || input.cursor === null || input.cursor === '' ? null : decodeCursor(input.cursor)
      const rows = await this.users.searchUsers(likePattern(q), limit + 1, cursor)
      const users = rows.slice(0, limit)
      const last = users[users.length - 1]
      return { users, nextCursor: rows.length > limit && last ? encodeCursor(last.createdAt, last.id) : null }
    } catch (error) {
      rethrowAccount(error)
    }
  }

  async getUser(accessToken: string, userId: string): Promise<AuthvoraUser> {
    try {
      await this.#admin(accessToken)
      const id = requireId(userId, 'User id')
      const user = await this.users.findUserById(id)
      if (!user) throw new AuthvoraError('USER_NOT_FOUND', 'User not found.')
      return user
    } catch (error) {
      rethrowAccount(error)
    }
  }

  async #guard<T>(fn: () => Promise<T>): Promise<T> {
    try {
      return await fn()
    } catch (error) {
      rethrowAccount(error)
    }
  }

  async #flag(userId: string, context: RequestContext, kind: 'disabled' | 'blacklist'): Promise<() => Promise<void>> {
    this.#require('account-lifecycle')
    const id = requireId(userId, 'User id')
    const user = await this.users.findUserById(id)
    if (!user) throw new AuthvoraError('USER_NOT_FOUND', 'User not found.')
    if (kind === 'disabled' && user.disabled) return async () => {}
    if (kind === 'blacklist' && user.blacklisted) return async () => {}
    const iso = this.config.now().toISOString()
    const events: AuthvoraEvent[] = []
    let applied = false
    await this.users.transaction(async () => {
      const changed = kind === 'disabled' ? await this.users.markDisabled(id, iso) : await this.users.markBlacklisted(id, iso)
      if (!changed) return
      applied = true
      if (kind === 'disabled') {
        const event = makeEvent('user.disabled', id, iso)
        await this.users.audit(event, context)
        events.push(event)
      }
      const revoked = await this.users.revokeAllForUser(id, iso)
      if (revoked > 0) {
        const cleared = makeEvent('session.revoked', id, iso, { reason: kind === 'disabled' ? 'disabled' : 'blacklist' })
        await this.users.audit(cleared, context)
        events.push(cleared)
      }
    })
    if (!applied) return async () => {}
    return async () => {
      await this.#finish(events)
    }
  }

  async #softDelete(userId: string, context: RequestContext): Promise<() => Promise<void>> {
    this.#require('account-lifecycle')
    const id = requireId(userId, 'User id')
    const user = await this.users.findUserById(id)
    if (!user) throw new AuthvoraError('USER_NOT_FOUND', 'User not found.')
    if (user.deletedAt) return async () => {}
    const iso = this.config.now().toISOString()
    const events: AuthvoraEvent[] = []
    let applied = false
    await this.users.transaction(async () => {
      const changed = await this.users.markSoftDeleted(id, iso)
      if (!changed) return
      applied = true
      const event = makeEvent('user.soft_deleted', id, iso)
      await this.users.audit(event, context)
      events.push(event)
      const revoked = await this.users.revokeAllForUser(id, iso)
      if (revoked > 0) {
        const cleared = makeEvent('session.revoked', id, iso, { reason: 'soft_deleted' })
        await this.users.audit(cleared, context)
        events.push(cleared)
      }
    })
    if (!applied) return async () => {}
    const snapshot: AuthvoraUser = { ...user, deletedAt: iso, updatedAt: iso }
    return async () => {
      await this.#finish(events, async () => {
        if (this.config.hooks.onUserDeleted) await this.config.hooks.onUserDeleted({ user: snapshot, mode: 'soft' })
      })
    }
  }

  async #hardDelete(userId: string, _context: RequestContext): Promise<() => Promise<void>> {
    this.#require('account-lifecycle')
    const id = requireId(userId, 'User id')
    const user = await this.users.findUserById(id)
    if (!user) throw new AuthvoraError('USER_NOT_FOUND', 'User not found.')
    const present = new Set(await readTableNames(this.store.db))
    const iso = this.config.now().toISOString()
    const event = makeEvent('user.hard_deleted', id, iso)
    await this.users.transaction(async () => {
      if (present.has('authvora_tenants')) {
        const founded = await this.tenants.listFounded(id)
        for (const tenant of founded) {
          const others = await this.tenants.countOtherMembers(tenant.id, id)
          if (others > 0) throw new AuthvoraError('INVALID_INPUT', TRANSFER_FIRST)
        }
        for (const tenant of founded) {
          if (present.has('authvora_tenant_api_keys')) {
            await this.store.db.run('DELETE FROM authvora_tenant_api_keys WHERE tenant_id = ?', [tenant.id])
          }
          await this.tenants.deleteTenant(tenant.id)
        }
      }
      if (present.has('authvora_oauth_states')) {
        await this.store.db.run('DELETE FROM authvora_oauth_states WHERE link_user_id = ?', [id])
      }
      if (present.has('authvora_webauthn_challenges')) {
        await this.store.db.run('DELETE FROM authvora_webauthn_challenges WHERE user_id = ?', [id])
      }
      if (present.has('authvora_email_login_otps')) {
        await this.store.db.run('DELETE FROM authvora_email_login_otps WHERE email = ?', [user.email])
      }
      if (present.has('authvora_tenant_invites')) {
        await this.store.db.run(
          'DELETE FROM authvora_tenant_invites WHERE email = ? OR invited_by_user_id = ? OR accepted_by_user_id = ?',
          [user.email, id, id],
        )
      }
      if (present.has('authvora_tenant_member_audit')) {
        await this.store.db.run('DELETE FROM authvora_tenant_member_audit WHERE actor_user_id = ? OR target_user_id = ?', [id, id])
      }
      await this.users.deleteAuditForUser(id)
      const removed = await this.users.deleteUser(id)
      if (!removed) throw new AuthvoraError('USER_NOT_FOUND', 'User not found.')
    })
    return async () => {
      await this.#finish([event], async () => {
        if (this.config.hooks.onUserDeleted) await this.config.hooks.onUserDeleted({ user, mode: 'hard' })
      })
    }
  }

  async #admin(accessToken: string): Promise<AuthvoraUser> {
    this.#require('admin-users')
    const verified = await this.identity.verifyAccess(accessToken)
    if (!verified.user.isAdmin) throw new AuthvoraError('ADMIN_REQUIRED', 'Admin access is required.')
    return verified.user
  }

  async #emailChange(userId: string): Promise<GdprExport['emailChange']> {
    if (!this.config.features.includes('email-change')) return null
    const pending = await this.users.findEmailChangeByUser(userId)
    if (!pending) return null
    return { newEmail: pending.newEmail, expiresAt: pending.expiresAt }
  }

  async #identities(userId: string): Promise<GdprIdentity[]> {
    const present = new Set(await readTableNames(this.store.db))
    if (!present.has('authvora_oauth_identities')) return []
    const rows = await this.store.db.all<{ provider: string; subject: string; email: string | null; created_at: string }>(
      'SELECT provider, subject, email, created_at FROM authvora_oauth_identities WHERE user_id = ? ORDER BY created_at ASC',
      [userId],
    )
    return rows.map((row) => ({
      provider: String(row.provider),
      subject: String(row.subject),
      email: row.email === null || row.email === undefined || row.email === '' ? null : String(row.email),
      createdAt: String(row.created_at),
    }))
  }

  async #finish(events: AuthvoraEvent[], effect?: () => Promise<void>): Promise<void> {
    if (this.config.hooks.onEvent) {
      for (const event of events) await this.config.hooks.onEvent(event)
    }
    if (effect) await effect()
  }

  #require(id: 'account-lifecycle' | 'admin-users'): void {
    if (!this.config.features.includes(id)) throw new AuthvoraError('FEATURE_DISABLED', `Feature ${id} is not enabled.`)
  }
}

function cleanQuery(value: unknown): string {
  if (value === undefined || value === null) return ''
  if (typeof value !== 'string') throw new AuthvoraError('INVALID_INPUT', 'Search query is invalid.')
  const q = value.trim()
  if (q.length > 200) throw new AuthvoraError('INVALID_INPUT', 'Search query is invalid.')
  return q
}

function cleanLimit(value: unknown): number {
  if (value === undefined || value === null || value === '') return 20
  const limit = typeof value === 'number' ? value : typeof value === 'string' && /^\d+$/.test(value) ? Number(value) : Number.NaN
  if (!Number.isInteger(limit) || limit < 1 || limit > 50) throw new AuthvoraError('INVALID_INPUT', 'Limit is invalid.')
  return limit
}

function likePattern(q: string): string {
  return `%${q.toLowerCase().replace(/[!%_]/g, (char) => `!${char}`)}%`
}

function encodeCursor(createdAt: string, id: string): string {
  return Buffer.from(`${createdAt}\n${id}`).toString('base64url')
}

function decodeCursor(value: unknown): { createdAt: string; id: string } {
  if (typeof value !== 'string' || value.length < 4 || value.length > 400) throw new AuthvoraError('INVALID_INPUT', 'Cursor is invalid.')
  let text = ''
  try {
    text = Buffer.from(value, 'base64url').toString('utf8')
  } catch {
    throw new AuthvoraError('INVALID_INPUT', 'Cursor is invalid.')
  }
  const split = text.split('\n')
  if (split.length !== 2) throw new AuthvoraError('INVALID_INPUT', 'Cursor is invalid.')
  const createdAt = split[0] ?? ''
  const id = split[1] ?? ''
  if (!/^\d{4}-\d{2}-\d{2}T[0-9:.Z+-]{8,30}$/.test(createdAt)) throw new AuthvoraError('INVALID_INPUT', 'Cursor is invalid.')
  if (!/^[A-Za-z0-9_-]{1,128}$/.test(id)) throw new AuthvoraError('INVALID_INPUT', 'Cursor is invalid.')
  return { createdAt, id }
}

function rethrowAccount(error: unknown): never {
  if (isAuthvoraError(error)) throw error
  const message = error instanceof Error ? error.message : String(error)
  if (/foreign key/i.test(message)) throw new AuthvoraError('INVALID_INPUT', TRANSFER_FIRST)
  if (/no such table|does not exist|doesn't exist/i.test(message) && /authvora_/i.test(message)) {
    throw new AuthvoraError('MIGRATIONS_PENDING', 'Run migrate before using identity methods.')
  }
  throw sanitizeDbError(error)
}
