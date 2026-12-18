import type { AuthvoraEvent, AuthvoraUser, RequestContext, SessionSummary } from './types.js'
import type { AuthvoraStore } from '../storage/store.js'

interface UserRow {
  id: string
  email: string
  first_name: string | null
  last_name: string | null
  preferred_language: string | null
  terms_accepted_at: string | null
  email_verified_at: string | null
  disabled: unknown
  deleted_at: string | null
  blacklisted: unknown
  is_admin: unknown
  created_at: string
  updated_at: string
}

interface SessionRow {
  id: string
  user_id: string
  refresh_token_hash: string
  active_tenant_id: string | null
  expires_at: string
  disabled: unknown
  revoked_at: string | null
  ip: string | null
  user_agent: string | null
  label: string | null
  created_at: string
  last_seen_at: string
}

export interface SessionRecord {
  id: string
  userId: string
  refreshTokenHash: string
  activeTenantId: string | null
  expiresAt: string
  disabled: boolean
  revokedAt: string | null
  ip: string | null
  userAgent: string | null
  label: string | null
  createdAt: string
  lastSeenAt: string
}

export interface AccessRecord {
  id: string
  sessionId: string
  expiresAt: string
}

export interface NewUser {
  id: string
  email: string
  firstName: string | null
  lastName: string | null
  preferredLanguage: string | null
  termsAcceptedAt: string | null
  emailVerifiedAt: string | null
  verificationTokenHash: string | null
  verificationExpiresAt: string | null
  verificationSentAt: string | null
  createdAt: string
}

export interface EmailVerificationRecord {
  user: AuthvoraUser
  tokenHash: string
  expiresAt: string | null
  sentAt: string | null
}

export interface PasswordResetRecord {
  user: AuthvoraUser
  tokenHash: string
  expiresAt: string | null
}

export interface EmailChangeRecord {
  id: string
  userId: string
  newEmail: string
  tokenHash: string
  expiresAt: string
  createdAt: string
  user?: AuthvoraUser
}

interface EmailChangeRow {
  id: string
  user_id: string
  new_email: string
  token_hash: string
  expires_at: string
  created_at: string
}

interface TokenRow extends UserRow {
  email_verification_token_hash: string | null
  email_verification_expires_at: string | null
  email_verification_sent_at: string | null
  password_reset_token_hash: string | null
  password_reset_expires_at: string | null
}

export interface NewSession {
  id: string
  userId: string
  refreshTokenHash: string
  activeTenantId: string | null
  expiresAt: string
  createdAt: string
  context: RequestContext
}

function flag(value: unknown): boolean {
  return value === true || value === 1 || value === '1'
}

function mapEmailChange(row: EmailChangeRow, user?: AuthvoraUser): EmailChangeRecord {
  return {
    id: String(row.id),
    userId: String(row.user_id),
    newEmail: String(row.new_email),
    tokenHash: String(row.token_hash),
    expiresAt: String(row.expires_at),
    createdAt: String(row.created_at),
    user,
  }
}

function text(value: unknown): string | null {
  if (value === undefined || value === null) return null
  const next = String(value)
  return next.length > 0 ? next : null
}

function mapUser(row: UserRow): AuthvoraUser {
  return {
    id: row.id,
    email: row.email,
    firstName: text(row.first_name),
    lastName: text(row.last_name),
    preferredLanguage: text(row.preferred_language),
    termsAcceptedAt: text(row.terms_accepted_at),
    emailVerifiedAt: text(row.email_verified_at),
    disabled: flag(row.disabled),
    deletedAt: text(row.deleted_at),
    blacklisted: flag(row.blacklisted),
    isAdmin: flag(row.is_admin),
    createdAt: String(row.created_at),
    updatedAt: String(row.updated_at),
  }
}

function mapSession(row: SessionRow): SessionRecord {
  return {
    id: row.id,
    userId: row.user_id,
    refreshTokenHash: row.refresh_token_hash,
    activeTenantId: text(row.active_tenant_id),
    expiresAt: String(row.expires_at),
    disabled: flag(row.disabled),
    revokedAt: text(row.revoked_at),
    ip: text(row.ip),
    userAgent: text(row.user_agent),
    label: text(row.label),
    createdAt: String(row.created_at),
    lastSeenAt: String(row.last_seen_at),
  }
}

export class IdentityRepository {
  constructor(private readonly store: AuthvoraStore) {}

  transaction<T>(fn: () => Promise<T>): Promise<T> {
    return this.store.db.transaction(fn)
  }

  async findUserByEmail(email: string): Promise<AuthvoraUser | undefined> {
    const row = await this.store.db.get<UserRow>('SELECT * FROM authvora_users WHERE email = ?', [email])
    return row ? mapUser(row) : undefined
  }

  async findUserById(id: string): Promise<AuthvoraUser | undefined> {
    const row = await this.store.db.get<UserRow>('SELECT * FROM authvora_users WHERE id = ?', [id])
    return row ? mapUser(row) : undefined
  }

  async insertUser(user: NewUser): Promise<void> {
    await this.store.db.run(
      `INSERT INTO authvora_users (
        id, email, first_name, last_name, preferred_language, terms_accepted_at,
        email_verified_at, email_verification_token_hash, email_verification_expires_at, email_verification_sent_at,
        password_reset_token_hash, password_reset_expires_at,
        disabled, deleted_at, blacklisted, is_admin, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, 0, NULL, 0, 0, ?, ?)`,
      [
        user.id,
        user.email,
        user.firstName,
        user.lastName,
        user.preferredLanguage,
        user.termsAcceptedAt,
        user.emailVerifiedAt,
        user.verificationTokenHash,
        user.verificationExpiresAt,
        user.verificationSentAt,
        user.createdAt,
        user.createdAt,
      ],
    )
  }

  async updateProfile(
    id: string,
    patch: { firstName?: string | null; lastName?: string | null; preferredLanguage?: string | null },
    updatedAt: string,
  ): Promise<AuthvoraUser | undefined> {
    const sets: string[] = []
    const params: unknown[] = []
    if (patch.firstName !== undefined) {
      sets.push('first_name = ?')
      params.push(patch.firstName)
    }
    if (patch.lastName !== undefined) {
      sets.push('last_name = ?')
      params.push(patch.lastName)
    }
    if (patch.preferredLanguage !== undefined) {
      sets.push('preferred_language = ?')
      params.push(patch.preferredLanguage)
    }
    sets.push('updated_at = ?')
    params.push(updatedAt, id)
    await this.store.db.run(`UPDATE authvora_users SET ${sets.join(', ')} WHERE id = ?`, params)
    return this.findUserById(id)
  }

  async setEmailVerification(userId: string, tokenHash: string, expiresAt: string, sentAt: string): Promise<void> {
    await this.store.db.run(
      `UPDATE authvora_users
       SET email_verification_token_hash = ?, email_verification_expires_at = ?, email_verification_sent_at = ?, updated_at = ?
       WHERE id = ?`,
      [tokenHash, expiresAt, sentAt, sentAt, userId],
    )
  }

  async consumeEmailVerification(userId: string, tokenHash: string, verifiedAt: string): Promise<boolean> {
    const result = await this.store.db.run(
      `UPDATE authvora_users
       SET email_verified_at = ?, updated_at = ?, email_verification_token_hash = NULL, email_verification_expires_at = NULL
       WHERE id = ? AND email_verification_token_hash = ? AND email_verified_at IS NULL AND email_verification_expires_at > ?`,
      [verifiedAt, verifiedAt, userId, tokenHash, verifiedAt],
    )
    return result.changes === 1
  }

  async emailVerificationSentAt(userId: string): Promise<string | null> {
    const row = await this.store.db.get<{ email_verification_sent_at: string | null }>(
      'SELECT email_verification_sent_at FROM authvora_users WHERE id = ?',
      [userId],
    )
    return text(row?.email_verification_sent_at)
  }

  async findEmailVerification(tokenHash: string): Promise<EmailVerificationRecord | undefined> {
    const row = await this.store.db.get<TokenRow>('SELECT * FROM authvora_users WHERE email_verification_token_hash = ?', [tokenHash])
    if (!row?.email_verification_token_hash) return undefined
    return {
      user: mapUser(row),
      tokenHash: String(row.email_verification_token_hash),
      expiresAt: text(row.email_verification_expires_at),
      sentAt: text(row.email_verification_sent_at),
    }
  }

  async setPasswordReset(userId: string, tokenHash: string, expiresAt: string, updatedAt: string): Promise<void> {
    await this.store.db.run(
      `UPDATE authvora_users
       SET password_reset_token_hash = ?, password_reset_expires_at = ?, updated_at = ?
       WHERE id = ?`,
      [tokenHash, expiresAt, updatedAt, userId],
    )
  }

  async consumePasswordReset(userId: string, tokenHash: string, updatedAt: string): Promise<boolean> {
    const result = await this.store.db.run(
      `UPDATE authvora_users
       SET password_reset_token_hash = NULL, password_reset_expires_at = NULL, updated_at = ?
       WHERE id = ? AND password_reset_token_hash = ? AND password_reset_expires_at > ?`,
      [updatedAt, userId, tokenHash, updatedAt],
    )
    return result.changes === 1
  }

  async findPasswordReset(tokenHash: string): Promise<PasswordResetRecord | undefined> {
    const row = await this.store.db.get<TokenRow>('SELECT * FROM authvora_users WHERE password_reset_token_hash = ?', [tokenHash])
    if (!row?.password_reset_token_hash) return undefined
    return {
      user: mapUser(row),
      tokenHash: String(row.password_reset_token_hash),
      expiresAt: text(row.password_reset_expires_at),
    }
  }

  async findEmailChangeByUser(userId: string): Promise<EmailChangeRecord | undefined> {
    const row = await this.store.db.get<EmailChangeRow>('SELECT * FROM authvora_email_changes WHERE user_id = ?', [userId])
    return row ? mapEmailChange(row) : undefined
  }

  async findEmailChangeByHash(tokenHash: string): Promise<EmailChangeRecord | undefined> {
    const row = await this.store.db.get<EmailChangeRow>('SELECT * FROM authvora_email_changes WHERE token_hash = ?', [tokenHash])
    if (!row) return undefined
    const user = await this.findUserById(row.user_id)
    if (!user) return undefined
    return mapEmailChange(row, user)
  }

  async replaceEmailChange(row: {
    id: string
    userId: string
    newEmail: string
    tokenHash: string
    expiresAt: string
    createdAt: string
  }): Promise<void> {
    await this.store.db.run('DELETE FROM authvora_email_changes WHERE user_id = ?', [row.userId])
    await this.store.db.run(
      `INSERT INTO authvora_email_changes (id, user_id, new_email, token_hash, expires_at, created_at)
       VALUES (?, ?, ?, ?, ?, ?)`,
      [row.id, row.userId, row.newEmail, row.tokenHash, row.expiresAt, row.createdAt],
    )
  }

  async consumeEmailChange(userId: string, tokenHash: string, now: string): Promise<boolean> {
    const result = await this.store.db.run(
      'DELETE FROM authvora_email_changes WHERE user_id = ? AND token_hash = ? AND expires_at > ?',
      [userId, tokenHash, now],
    )
    return result.changes === 1
  }

  async applyEmailChange(userId: string, email: string, verifiedAt: string): Promise<boolean> {
    const result = await this.store.db.run(
      `UPDATE authvora_users
       SET email = ?, email_verified_at = ?, updated_at = ?,
           email_verification_token_hash = NULL, email_verification_expires_at = NULL, email_verification_sent_at = NULL
       WHERE id = ? AND disabled = 0 AND blacklisted = 0 AND deleted_at IS NULL`,
      [email, verifiedAt, verifiedAt, userId],
    )
    return result.changes === 1
  }

  async activePasswordHash(userId: string): Promise<string | undefined> {
    const row = await this.store.db.get<{ password_hash: string }>(
      'SELECT password_hash FROM authvora_user_passwords WHERE user_id = ? AND active = 1 ORDER BY created_at DESC LIMIT 1',
      [userId],
    )
    return row?.password_hash
  }

  async insertActivePassword(userId: string, id: string, passwordHash: string, createdAt: string, historyLimit: number): Promise<void> {
    await this.store.db.run('UPDATE authvora_user_passwords SET active = 0 WHERE user_id = ? AND active = 1', [userId])
    await this.store.db.run(
      'INSERT INTO authvora_user_passwords (id, user_id, password_hash, active, created_at) VALUES (?, ?, ?, 1, ?)',
      [id, userId, passwordHash, createdAt],
    )
    const inactive = await this.store.db.all<{ id: string }>(
      'SELECT id FROM authvora_user_passwords WHERE user_id = ? AND active = 0 ORDER BY created_at DESC',
      [userId],
    )
    for (const row of inactive.slice(Math.max(0, historyLimit))) {
      await this.store.db.run('DELETE FROM authvora_user_passwords WHERE id = ?', [row.id])
    }
  }

  async insertSession(session: NewSession): Promise<void> {
    await this.store.db.run(
      `INSERT INTO authvora_sessions (
        id, user_id, refresh_token_hash, active_tenant_id, expires_at, disabled, revoked_at,
        ip, user_agent, label, created_at, last_seen_at
      ) VALUES (?, ?, ?, ?, ?, 0, NULL, ?, ?, ?, ?, ?)`,
      [
        session.id,
        session.userId,
        session.refreshTokenHash,
        session.activeTenantId,
        session.expiresAt,
        clip(session.context.ip, 64),
        clip(session.context.userAgent, 512),
        clip(session.context.label, 80),
        session.createdAt,
        session.createdAt,
      ],
    )
  }

  async insertAccess(id: string, sessionId: string, accessTokenHash: string, expiresAt: string, createdAt: string): Promise<void> {
    await this.store.db.run(
      'INSERT INTO authvora_session_accesses (id, session_id, access_token_hash, last_active_at, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?)',
      [id, sessionId, accessTokenHash, createdAt, expiresAt, createdAt],
    )
  }

  async findSession(id: string): Promise<SessionRecord | undefined> {
    const row = await this.store.db.get<SessionRow>('SELECT * FROM authvora_sessions WHERE id = ?', [id])
    return row ? mapSession(row) : undefined
  }

  async findAccessByHash(accessTokenHash: string): Promise<AccessRecord | undefined> {
    const row = await this.store.db.get<{ id: string; session_id: string; expires_at: string }>(
      'SELECT id, session_id, expires_at FROM authvora_session_accesses WHERE access_token_hash = ?',
      [accessTokenHash],
    )
    if (!row) return undefined
    return { id: row.id, sessionId: row.session_id, expiresAt: String(row.expires_at) }
  }

  async rotateRefresh(id: string, previousHash: string, nextHash: string, expiresAt: string, seenAt: string): Promise<boolean> {
    const result = await this.store.db.run(
      `UPDATE authvora_sessions
       SET refresh_token_hash = ?, expires_at = ?, last_seen_at = ?
       WHERE id = ? AND refresh_token_hash = ? AND disabled = 0`,
      [nextHash, expiresAt, seenAt, id, previousHash],
    )
    return result.changes === 1
  }

  async setActiveTenant(id: string, tenantId: string | null): Promise<void> {
    await this.store.db.run('UPDATE authvora_sessions SET active_tenant_id = ? WHERE id = ?', [tenantId, id])
  }

  async revokeSession(id: string, revokedAt: string): Promise<boolean> {
    const result = await this.store.db.run(
      'UPDATE authvora_sessions SET disabled = 1, revoked_at = ? WHERE id = ? AND disabled = 0',
      [revokedAt, id],
    )
    return result.changes === 1
  }

  async revokeAllForUser(userId: string, revokedAt: string, exceptSessionId?: string | null): Promise<number> {
    if (exceptSessionId) {
      const result = await this.store.db.run(
        'UPDATE authvora_sessions SET disabled = 1, revoked_at = ? WHERE user_id = ? AND disabled = 0 AND id <> ?',
        [revokedAt, userId, exceptSessionId],
      )
      return result.changes
    }
    const result = await this.store.db.run(
      'UPDATE authvora_sessions SET disabled = 1, revoked_at = ? WHERE user_id = ? AND disabled = 0',
      [revokedAt, userId],
    )
    return result.changes
  }

  async markDisabled(userId: string, updatedAt: string): Promise<boolean> {
    const result = await this.store.db.run('UPDATE authvora_users SET disabled = 1, updated_at = ? WHERE id = ? AND disabled = 0', [updatedAt, userId])
    return result.changes === 1
  }

  async markBlacklisted(userId: string, updatedAt: string): Promise<boolean> {
    const result = await this.store.db.run('UPDATE authvora_users SET blacklisted = 1, updated_at = ? WHERE id = ? AND blacklisted = 0', [updatedAt, userId])
    return result.changes === 1
  }

  async markSoftDeleted(userId: string, deletedAt: string): Promise<boolean> {
    const result = await this.store.db.run(
      'UPDATE authvora_users SET deleted_at = ?, updated_at = ? WHERE id = ? AND deleted_at IS NULL',
      [deletedAt, deletedAt, userId],
    )
    return result.changes === 1
  }

  async deleteUser(id: string): Promise<boolean> {
    const result = await this.store.db.run('DELETE FROM authvora_users WHERE id = ?', [id])
    return result.changes === 1
  }

  async deleteAuditForUser(userId: string): Promise<void> {
    await this.store.db.run('DELETE FROM authvora_audit_logs WHERE actor_user_id = ?', [userId])
  }

  async searchUsers(pattern: string, limit: number, cursor: { createdAt: string; id: string } | null): Promise<AuthvoraUser[]> {
    const params: unknown[] = [pattern, pattern, pattern, pattern]
    let cursorSql = ''
    if (cursor) {
      cursorSql = 'AND (created_at < ? OR (created_at = ? AND id < ?))'
      params.push(cursor.createdAt, cursor.createdAt, cursor.id)
    }
    params.push(limit)
    const rows = await this.store.db.all<UserRow>(
      `SELECT * FROM authvora_users
       WHERE (
         LOWER(email) LIKE ? ESCAPE '!'
         OR LOWER(COALESCE(first_name, '')) LIKE ? ESCAPE '!'
         OR LOWER(COALESCE(last_name, '')) LIKE ? ESCAPE '!'
         OR LOWER(id) LIKE ? ESCAPE '!'
       )
       ${cursorSql}
       ORDER BY created_at DESC, id DESC
       LIMIT ?`,
      params,
    )
    return rows.map((row) => mapUser(row))
  }

  async listForUser(userId: string): Promise<SessionSummary[]> {
    const rows = await this.store.db.all<SessionRow>(
      `SELECT id, user_id, '' AS refresh_token_hash, active_tenant_id, expires_at, disabled, revoked_at, ip, user_agent, label, created_at, last_seen_at
       FROM authvora_sessions WHERE user_id = ? ORDER BY created_at DESC`,
      [userId],
    )
    return rows.map((row) => {
      const session = mapSession(row)
      return {
        id: session.id,
        userId: session.userId,
        expiresAt: session.expiresAt,
        disabled: session.disabled,
        revokedAt: session.revokedAt,
        ip: session.ip,
        userAgent: session.userAgent,
        label: session.label,
        createdAt: session.createdAt,
        lastSeenAt: session.lastSeenAt,
      }
    })
  }

  async audit(event: AuthvoraEvent, context: RequestContext = {}): Promise<void> {
    const metadata = {
      schemaVersion: event.schemaVersion,
      eventId: event.eventId,
      sessionId: event.sessionId ?? null,
      reason: event.reason ?? null,
      fields: event.fields ?? null,
      email: event.email ?? null,
      provider: event.provider ?? null,
      tenantId: event.tenantId ?? null,
      targetUserId: event.targetUserId ?? null,
      inviteId: event.inviteId ?? null,
      clientId: event.clientId ?? null,
    }
    const actor = event.userId.length > 0 ? event.userId : null
    await this.store.db.run(
      `INSERT INTO authvora_audit_logs (
        id, actor_user_id, action, target_type, target_id, metadata_json, ip, user_agent, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        event.eventId,
        actor,
        event.event,
        event.clientId ? 'mcp_client' : event.tenantId ? 'tenant' : event.sessionId ? 'session' : 'user',
        event.clientId ?? event.tenantId ?? event.sessionId ?? actor,
        JSON.stringify(metadata),
        clip(context.ip, 64),
        clip(context.userAgent, 512),
        event.timestamp,
      ],
    )
  }
}

function clip(value: string | null | undefined, max: number): string | null {
  if (!value) return null
  const trimmed = value.trim()
  if (!trimmed) return null
  return trimmed.slice(0, max)
}
