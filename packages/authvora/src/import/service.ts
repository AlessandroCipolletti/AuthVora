import { randomUUID } from 'node:crypto'
import type { ResolvedConfig } from '../config.js'
import { AuthvoraError, isAuthvoraError, sanitizeDbError } from '../errors.js'
import type { AuthvoraStore } from '../storage/store.js'
import { readTableNames } from '../storage/migrations.js'
import { cleanRole, cleanTenantName, normalizeEmail, requireId } from '../tenancy/text.js'
import { isAcceptablePasswordHash } from '../identity/password.js'
import { isOAuthProviderId, type OAuthProviderId } from '../oauth/types.js'

export interface ImportReport {
  kind: 'users' | 'tenants' | 'members'
  read: number
  created: number
  updated: number
}

interface ParsedPassword {
  id: string | null
  passwordHash: string
  active: boolean
  createdAt: string | null
}

interface ParsedIdentity {
  id: string | null
  provider: OAuthProviderId
  subject: string
  email: string | null
  createdAt: string | null
}

interface ParsedUser {
  id: string
  email: string
  firstName: string | null
  lastName: string | null
  preferredLanguage: string | null
  termsAcceptedAt: string | null
  emailVerifiedAt: string | null
  disabled: boolean
  deletedAt: string | null
  blacklisted: boolean
  isAdmin: boolean
  createdAt: string | null
  updatedAt: string | null
  passwords: ParsedPassword[]
  oauthIdentities: ParsedIdentity[]
}

interface ParsedTenant {
  id: string
  name: string
  founderUserId: string
  createdAt: string | null
  updatedAt: string | null
}

interface ParsedMember {
  id: string | null
  tenantId: string
  userId: string
  role: 'owner' | 'member'
  createdAt: string | null
  updatedAt: string | null
}

const OAUTH_FEATURES = ['oauth-google', 'oauth-facebook', 'oauth-github', 'oauth-apple'] as const

const FORBIDDEN = new Set([
  'session',
  'sessions',
  'refreshToken',
  'refresh_token',
  'accessToken',
  'access_token',
  'cookie',
  'cookies',
  'password',
  'emailVerificationToken',
  'email_verification_token',
  'verificationToken',
  'verification_token',
  'passwordResetToken',
  'password_reset_token',
  'resetToken',
  'reset_token',
  'inviteToken',
  'invite_token',
  'otp',
  'otpCode',
  'otp_code',
  'apiKey',
  'api_key',
  'secret',
])

/**
 * Upserts users, tenants, and memberships. Preserves caller ids and password hashes.
 * Does not create sessions, send mail, or emit events.
 */
export class ImportService {
  constructor(
    private readonly store: AuthvoraStore,
    private readonly config: ResolvedConfig,
  ) {}

  async users(input: unknown): Promise<ImportReport> {
    const parsed = recordsOf(input, 'users').map((record) => parseUser(record))
    await this.#requireTables(['authvora_users', 'authvora_user_passwords'])
    if (parsed.some((user) => user.oauthIdentities.length > 0)) {
      if (!OAUTH_FEATURES.some((id) => this.config.features.includes(id))) {
        throw new AuthvoraError('FEATURE_DISABLED', 'OAuth identities require an enabled oauth feature.')
      }
      await this.#requireTables(['authvora_oauth_identities'])
    }
    const now = this.config.now().toISOString()
    return this.#write('users', parsed.length, async () => {
      let created = 0
      let updated = 0
      for (const user of parsed) {
        if (await this.#upsertUser(user, now)) created += 1
        else updated += 1
      }
      return { created, updated }
    })
  }

  async tenants(input: unknown): Promise<ImportReport> {
    this.#requireFeature('tenancy')
    const parsed = recordsOf(input, 'tenants').map((record) => parseTenant(record))
    await this.#requireTables(['authvora_tenants', 'authvora_users'])
    const now = this.config.now().toISOString()
    return this.#write('tenants', parsed.length, async () => {
      let created = 0
      let updated = 0
      for (const tenant of parsed) {
        if (await this.#upsertTenant(tenant, now)) created += 1
        else updated += 1
      }
      return { created, updated }
    })
  }

  async members(input: unknown): Promise<ImportReport> {
    this.#requireFeature('tenancy')
    const parsed = recordsOf(input, 'members').map((record) => parseMember(record))
    await this.#requireTables(['authvora_tenant_members', 'authvora_tenants', 'authvora_users'])
    const now = this.config.now().toISOString()
    return this.#write('members', parsed.length, async () => {
      let created = 0
      let updated = 0
      for (const member of parsed) {
        if (await this.#upsertMember(member, now)) created += 1
        else updated += 1
      }
      return { created, updated }
    })
  }

  #requireFeature(id: 'tenancy'): void {
    if (!this.config.features.includes(id)) throw new AuthvoraError('FEATURE_DISABLED', `Feature ${id} is not enabled.`)
  }

  async #requireTables(names: readonly string[]): Promise<void> {
    const present = new Set(await readTableNames(this.store.db))
    if (names.some((name) => !present.has(name))) {
      throw new AuthvoraError('MIGRATIONS_PENDING', 'Run migrate before import.')
    }
  }

  async #write(
    kind: ImportReport['kind'],
    read: number,
    fn: () => Promise<{ created: number; updated: number }>,
  ): Promise<ImportReport> {
    try {
      const counts = await this.store.db.transaction(fn)
      return { kind, read, created: counts.created, updated: counts.updated }
    } catch (error) {
      rethrow(error)
    }
  }

  async #upsertUser(user: ParsedUser, now: string): Promise<boolean> {
    const createdAt = user.createdAt ?? now
    const updatedAt = user.updatedAt ?? createdAt
    const byId = await this.store.db.get<{ id: string }>('SELECT id FROM authvora_users WHERE id = ?', [user.id])
    const byEmail = await this.store.db.get<{ id: string }>('SELECT id FROM authvora_users WHERE email = ?', [user.email])
    if (byId) {
      if (byEmail && byEmail.id !== byId.id) throw new AuthvoraError('EMAIL_IN_USE', 'An account with that email already exists.')
      await this.store.db.run(
        `UPDATE authvora_users
         SET email = ?, first_name = ?, last_name = ?, preferred_language = ?, terms_accepted_at = ?, email_verified_at = ?,
             disabled = ?, deleted_at = ?, blacklisted = ?, is_admin = ?, updated_at = ?
         WHERE id = ?`,
        [
          user.email,
          user.firstName,
          user.lastName,
          user.preferredLanguage,
          user.termsAcceptedAt,
          user.emailVerifiedAt,
          bit(user.disabled),
          user.deletedAt,
          bit(user.blacklisted),
          bit(user.isAdmin),
          updatedAt,
          user.id,
        ],
      )
      await this.#upsertPasswords(user.id, user.passwords, createdAt)
      await this.#upsertIdentities(user.id, user.oauthIdentities, createdAt)
      return false
    }
    if (byEmail) throw new AuthvoraError('EMAIL_IN_USE', 'An account with that email already exists.')
    await this.store.db.run(
      `INSERT INTO authvora_users (
        id, email, first_name, last_name, preferred_language, terms_accepted_at, email_verified_at,
        email_verification_token_hash, email_verification_expires_at, email_verification_sent_at,
        password_reset_token_hash, password_reset_expires_at,
        disabled, deleted_at, blacklisted, is_admin, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, NULL, NULL, NULL, NULL, ?, ?, ?, ?, ?, ?)`,
      [
        user.id,
        user.email,
        user.firstName,
        user.lastName,
        user.preferredLanguage,
        user.termsAcceptedAt,
        user.emailVerifiedAt,
        bit(user.disabled),
        user.deletedAt,
        bit(user.blacklisted),
        bit(user.isAdmin),
        createdAt,
        updatedAt,
      ],
    )
    await this.#upsertPasswords(user.id, user.passwords, createdAt)
    await this.#upsertIdentities(user.id, user.oauthIdentities, createdAt)
    return true
  }

  async #upsertPasswords(userId: string, passwords: readonly ParsedPassword[], fallbackCreatedAt: string): Promise<void> {
    if (passwords.length === 0) return
    if (passwords.some((password) => password.active)) {
      await this.store.db.run('UPDATE authvora_user_passwords SET active = 0 WHERE user_id = ?', [userId])
    }
    for (const password of passwords) {
      const createdAt = password.createdAt ?? fallbackCreatedAt
      const existing = await this.#findPassword(userId, password)
      if (existing) {
        await this.store.db.run(
          'UPDATE authvora_user_passwords SET password_hash = ?, active = ? WHERE id = ? AND user_id = ?',
          [password.passwordHash, bit(password.active), existing, userId],
        )
        continue
      }
      await this.store.db.run(
        'INSERT INTO authvora_user_passwords (id, user_id, password_hash, active, created_at) VALUES (?, ?, ?, ?, ?)',
        [password.id ?? randomUUID(), userId, password.passwordHash, bit(password.active), createdAt],
      )
    }
  }

  async #findPassword(userId: string, password: ParsedPassword): Promise<string | undefined> {
    if (password.id) {
      const byId = await this.store.db.get<{ id: string; user_id: string }>(
        'SELECT id, user_id FROM authvora_user_passwords WHERE id = ?',
        [password.id],
      )
      if (byId && byId.user_id !== userId) throw new AuthvoraError('INVALID_INPUT', 'Password id belongs to another user.')
      if (byId) return byId.id
    }
    const byHash = await this.store.db.get<{ id: string }>(
      'SELECT id FROM authvora_user_passwords WHERE user_id = ? AND password_hash = ?',
      [userId, password.passwordHash],
    )
    return byHash?.id
  }

  async #upsertIdentities(userId: string, identities: readonly ParsedIdentity[], fallbackCreatedAt: string): Promise<void> {
    for (const identity of identities) {
      const createdAt = identity.createdAt ?? fallbackCreatedAt
      const bySubject = await this.store.db.get<{ id: string; user_id: string }>(
        'SELECT id, user_id FROM authvora_oauth_identities WHERE provider = ? AND subject = ?',
        [identity.provider, identity.subject],
      )
      if (bySubject && bySubject.user_id !== userId) {
        throw new AuthvoraError('OAUTH_IDENTITY_IN_USE', 'That provider account is already linked.')
      }
      const byProvider = await this.store.db.get<{ id: string; subject: string }>(
        'SELECT id, subject FROM authvora_oauth_identities WHERE user_id = ? AND provider = ?',
        [userId, identity.provider],
      )
      if (byProvider && byProvider.subject !== identity.subject) {
        throw new AuthvoraError('INVALID_INPUT', 'This user already has a different subject for that provider.')
      }
      const existingId = bySubject?.id ?? byProvider?.id
      if (existingId) {
        if (identity.id && identity.id !== existingId) {
          const taken = await this.store.db.get<{ id: string }>('SELECT id FROM authvora_oauth_identities WHERE id = ?', [identity.id])
          if (taken) throw new AuthvoraError('INVALID_INPUT', 'OAuth identity id belongs to another row.')
        }
        await this.store.db.run(
          'UPDATE authvora_oauth_identities SET email = ?, updated_at = ? WHERE id = ?',
          [identity.email, createdAt, existingId],
        )
        continue
      }
      if (identity.id) {
        const taken = await this.store.db.get<{ id: string }>('SELECT id FROM authvora_oauth_identities WHERE id = ?', [identity.id])
        if (taken) throw new AuthvoraError('INVALID_INPUT', 'OAuth identity id belongs to another row.')
      }
      await this.store.db.run(
        `INSERT INTO authvora_oauth_identities (id, user_id, provider, subject, email, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)`,
        [identity.id ?? randomUUID(), userId, identity.provider, identity.subject, identity.email, createdAt, createdAt],
      )
    }
  }

  async #upsertTenant(tenant: ParsedTenant, now: string): Promise<boolean> {
    const founder = await this.store.db.get<{ id: string }>('SELECT id FROM authvora_users WHERE id = ?', [tenant.founderUserId])
    if (!founder) throw new AuthvoraError('INVALID_INPUT', 'Founder user does not exist. Import users first.')
    const createdAt = tenant.createdAt ?? now
    const updatedAt = tenant.updatedAt ?? createdAt
    const existing = await this.store.db.get<{ id: string }>('SELECT id FROM authvora_tenants WHERE id = ?', [tenant.id])
    if (existing) {
      await this.store.db.run(
        'UPDATE authvora_tenants SET founder_user_id = ?, name = ?, updated_at = ? WHERE id = ?',
        [tenant.founderUserId, tenant.name, updatedAt, tenant.id],
      )
      return false
    }
    await this.store.db.run(
      'INSERT INTO authvora_tenants (id, founder_user_id, name, created_at, updated_at) VALUES (?, ?, ?, ?, ?)',
      [tenant.id, tenant.founderUserId, tenant.name, createdAt, updatedAt],
    )
    return true
  }

  async #upsertMember(member: ParsedMember, now: string): Promise<boolean> {
    const user = await this.store.db.get<{ id: string }>('SELECT id FROM authvora_users WHERE id = ?', [member.userId])
    if (!user) throw new AuthvoraError('INVALID_INPUT', 'Member user does not exist. Import users first.')
    const tenant = await this.store.db.get<{ id: string }>('SELECT id FROM authvora_tenants WHERE id = ?', [member.tenantId])
    if (!tenant) throw new AuthvoraError('TENANT_NOT_FOUND', 'Tenant id is unknown. Import tenants first.')
    const createdAt = member.createdAt ?? now
    const updatedAt = member.updatedAt ?? createdAt
    const existing = await this.store.db.get<{ id: string }>(
      'SELECT id FROM authvora_tenant_members WHERE tenant_id = ? AND user_id = ?',
      [member.tenantId, member.userId],
    )
    if (existing) {
      if (member.id && member.id !== existing.id) {
        const taken = await this.store.db.get<{ id: string }>('SELECT id FROM authvora_tenant_members WHERE id = ?', [member.id])
        if (taken && taken.id !== existing.id) throw new AuthvoraError('INVALID_INPUT', 'Membership id belongs to another row.')
      }
      await this.store.db.run(
        'UPDATE authvora_tenant_members SET role = ?, updated_at = ? WHERE id = ?',
        [member.role, updatedAt, existing.id],
      )
      return false
    }
    if (member.id) {
      const taken = await this.store.db.get<{ id: string }>('SELECT id FROM authvora_tenant_members WHERE id = ?', [member.id])
      if (taken) throw new AuthvoraError('INVALID_INPUT', 'Membership id belongs to another row.')
    }
    await this.store.db.run(
      'INSERT INTO authvora_tenant_members (id, tenant_id, user_id, role, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)',
      [member.id ?? randomUUID(), member.tenantId, member.userId, member.role, createdAt, updatedAt],
    )
    return true
  }
}

function recordsOf(input: unknown, key: 'users' | 'tenants' | 'members'): Record<string, unknown>[] {
  assertNoSecrets(input)
  if (Array.isArray(input)) return input.map((item, index) => recordObject(item, `${key}[${index}]`))
  if (input && typeof input === 'object') {
    const record = input as Record<string, unknown>
    if (key in record) {
      if (!Array.isArray(record[key])) throw new AuthvoraError('INVALID_INPUT', `Import ${key} must be an array.`)
      return record[key].map((item, index) => recordObject(item, `${key}[${index}]`))
    }
    return [recordObject(input, key)]
  }
  throw new AuthvoraError('INVALID_INPUT', 'Import file must be a JSON array, a JSON object, or NDJSON.')
}

function recordObject(value: unknown, label: string): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new AuthvoraError('INVALID_INPUT', `${label} must be an object.`)
  }
  return value as Record<string, unknown>
}

function assertNoSecrets(value: unknown): void {
  if (Array.isArray(value)) {
    for (const item of value) assertNoSecrets(item)
    return
  }
  if (!value || typeof value !== 'object') return
  for (const [key, child] of Object.entries(value)) {
    if (FORBIDDEN.has(key)) {
      throw new AuthvoraError('INVALID_INPUT', 'Import does not accept sessions, tokens, plaintext passwords, or secrets.', { field: key })
    }
    assertNoSecrets(child)
  }
}

function parseUser(record: Record<string, unknown>): ParsedUser {
  const email = normalizeEmail(record.email)
  if (!email) throw new AuthvoraError('INVALID_INPUT', 'User email is invalid.')
  const passwords = parsePasswords(record)
  const active = passwords.filter((password) => password.active)
  if (active.length > 1) throw new AuthvoraError('INVALID_INPUT', 'A user import can include only one active password.')
  return {
    id: requireId(record.id, 'User id'),
    email,
    firstName: optionalName(record.firstName, 'firstName'),
    lastName: optionalName(record.lastName, 'lastName'),
    preferredLanguage: optionalLanguage(record.preferredLanguage),
    termsAcceptedAt: optionalTime(record.termsAcceptedAt, 'termsAcceptedAt'),
    emailVerifiedAt: optionalTime(record.emailVerifiedAt, 'emailVerifiedAt'),
    disabled: flag(record.disabled, 'disabled'),
    deletedAt: optionalTime(record.deletedAt, 'deletedAt'),
    blacklisted: flag(record.blacklisted, 'blacklisted'),
    isAdmin: flag(record.isAdmin, 'isAdmin'),
    createdAt: optionalTime(record.createdAt, 'createdAt'),
    updatedAt: optionalTime(record.updatedAt, 'updatedAt'),
    passwords,
    oauthIdentities: parseIdentities(record.oauthIdentities),
  }
}

function parsePasswords(record: Record<string, unknown>): ParsedPassword[] {
  const listed = record.passwords
  const shorthand = record.passwordHash
  if (listed !== undefined && shorthand !== undefined) {
    throw new AuthvoraError('INVALID_INPUT', 'Pass passwordHash on each passwords entry, not both shapes.')
  }
  if (listed === undefined) {
    if (shorthand === undefined) return []
    return [parsePassword({ passwordHash: shorthand, active: true }, 0)]
  }
  if (!Array.isArray(listed)) throw new AuthvoraError('INVALID_INPUT', 'passwords must be an array.')
  const passwords = listed.map((item, index) => parsePassword(recordObject(item, `passwords[${index}]`), index))
  const ids = new Set<string>()
  for (const password of passwords) {
    if (!password.id) continue
    if (ids.has(password.id)) throw new AuthvoraError('INVALID_INPUT', 'Password ids in one user must be unique.')
    ids.add(password.id)
  }
  return passwords
}

function parsePassword(record: Record<string, unknown>, index: number): ParsedPassword {
  if (typeof record.passwordHash !== 'string' || !isAcceptablePasswordHash(record.passwordHash)) {
    throw new AuthvoraError('INVALID_INPUT', 'Password hashes must be bcrypt or Argon2id. AuthVora does not rehash on import.', { index })
  }
  return {
    id: record.id === undefined ? null : requireId(record.id, 'Password id'),
    passwordHash: record.passwordHash,
    active: record.active === undefined ? false : flag(record.active, 'active'),
    createdAt: optionalTime(record.createdAt, 'createdAt'),
  }
}

function parseIdentities(value: unknown): ParsedIdentity[] {
  if (value === undefined) return []
  if (!Array.isArray(value)) throw new AuthvoraError('INVALID_INPUT', 'oauthIdentities must be an array.')
  const identities = value.map((item, index) => parseIdentity(recordObject(item, `oauthIdentities[${index}]`)))
  const providers = new Set<string>()
  for (const identity of identities) {
    if (providers.has(identity.provider)) {
      throw new AuthvoraError('INVALID_INPUT', 'A user import can include only one identity per provider.')
    }
    providers.add(identity.provider)
  }
  return identities
}

function parseIdentity(record: Record<string, unknown>): ParsedIdentity {
  const provider = typeof record.provider === 'string' ? record.provider : ''
  const subject = typeof record.subject === 'string' ? record.subject.trim() : ''
  if (!isOAuthProviderId(provider) || subject.length === 0 || subject.length > 255) {
    throw new AuthvoraError('INVALID_INPUT', 'OAuth identity requires a provider and subject.')
  }
  let email: string | null = null
  if (record.email !== undefined && record.email !== null) {
    email = normalizeEmail(record.email)
    if (!email) throw new AuthvoraError('INVALID_INPUT', 'OAuth identity email is invalid.')
  }
  return {
    id: record.id === undefined ? null : requireId(record.id, 'OAuth identity id'),
    provider,
    subject,
    email,
    createdAt: optionalTime(record.createdAt, 'createdAt'),
  }
}

function parseTenant(record: Record<string, unknown>): ParsedTenant {
  return {
    id: requireId(record.id, 'Tenant id'),
    name: cleanTenantName(record.name),
    founderUserId: requireId(record.founderUserId, 'Founder user id'),
    createdAt: optionalTime(record.createdAt, 'createdAt'),
    updatedAt: optionalTime(record.updatedAt, 'updatedAt'),
  }
}

function parseMember(record: Record<string, unknown>): ParsedMember {
  return {
    id: record.id === undefined ? null : requireId(record.id, 'Membership id'),
    tenantId: requireId(record.tenantId, 'Tenant id'),
    userId: requireId(record.userId, 'User id'),
    role: cleanRole(record.role),
    createdAt: optionalTime(record.createdAt, 'createdAt'),
    updatedAt: optionalTime(record.updatedAt, 'updatedAt'),
  }
}

function optionalName(value: unknown, field: string): string | null {
  if (value === undefined || value === null) return null
  if (typeof value !== 'string') throw new AuthvoraError('INVALID_INPUT', `${field} must be a string or null.`)
  const trimmed = value.trim()
  if (trimmed.length > 200) throw new AuthvoraError('INVALID_INPUT', `${field} is too long.`)
  return trimmed || null
}

function optionalLanguage(value: unknown): string | null {
  if (value === undefined || value === null || value === '') return null
  if (typeof value !== 'string' || !/^[A-Za-z]{2,8}(-[A-Za-z0-9]{1,8})*$/.test(value)) {
    throw new AuthvoraError('INVALID_INPUT', 'preferredLanguage must be a language tag.')
  }
  return value
}

function optionalTime(value: unknown, field: string): string | null {
  if (value === undefined || value === null || value === '') return null
  if (typeof value !== 'string' || !Number.isFinite(Date.parse(value))) {
    throw new AuthvoraError('INVALID_INPUT', `${field} must be an ISO timestamp.`)
  }
  return new Date(value).toISOString()
}

function flag(value: unknown, field: string): boolean {
  if (value === undefined) return false
  if (typeof value !== 'boolean') throw new AuthvoraError('INVALID_INPUT', `${field} must be a boolean.`)
  return value
}

function bit(value: boolean): number {
  return value ? 1 : 0
}

function rethrow(error: unknown): never {
  if (isAuthvoraError(error)) throw error
  const message = error instanceof Error ? error.message : String(error)
  if (/unique|duplicate/i.test(message) && /email/i.test(message)) {
    throw new AuthvoraError('EMAIL_IN_USE', 'An account with that email already exists.')
  }
  if (/unique|duplicate/i.test(message) && /oauth/i.test(message)) {
    throw new AuthvoraError('OAUTH_IDENTITY_IN_USE', 'That provider account is already linked.')
  }
  if (/no such table|does not exist|doesn't exist/i.test(message) && /authvora_/i.test(message)) {
    throw new AuthvoraError('MIGRATIONS_PENDING', 'Run migrate before import.')
  }
  throw sanitizeDbError(error)
}
