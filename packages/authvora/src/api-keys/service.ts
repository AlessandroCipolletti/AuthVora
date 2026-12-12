import { randomBytes, randomUUID } from 'node:crypto'
import type { ResolvedConfig } from '../config.js'
import { AuthvoraError, isAuthvoraError, sanitizeDbError } from '../errors.js'
import { hashToken, hashesEqual } from '../identity/jwt.js'
import type { AuthvoraEvent, RequestContext } from '../identity/types.js'
import type { IdentityService } from '../identity/service.js'
import { IdentityRepository } from '../identity/repository.js'
import type { AuthvoraStore } from '../storage/store.js'
import { lookupTenantAccess, makeEvent } from '../tenancy/lifecycle.js'
import { TenancyRepository } from '../tenancy/repository.js'
import { requireTenantId } from '../tenancy/text.js'
import type { ApiKeyMeta, ApiKeyPrincipal, ApiKeyRotation } from './types.js'
import { ApiKeyRepository, type ApiKeyRecord } from './repository.js'

const KEY_PREFIX = 'avk_'
const DUMMY_MATERIAL = `${KEY_PREFIX}${'0'.repeat(64)}`
const DUMMY_HASH = hashToken(DUMMY_MATERIAL)

export class ApiKeyService {
  private readonly keys: ApiKeyRepository
  private readonly tenants: TenancyRepository
  private readonly users: IdentityRepository

  constructor(
    store: AuthvoraStore,
    private readonly config: ResolvedConfig,
    private readonly identity: IdentityService,
  ) {
    this.keys = new ApiKeyRepository(store)
    this.tenants = new TenancyRepository(store)
    this.users = new IdentityRepository(store)
  }

  async rotate(accessToken: string, tenantId: string, context: RequestContext = {}): Promise<ApiKeyRotation> {
    const prepared = await this.#guard(() => this.#rotate(accessToken, tenantId, context))
    if (this.config.hooks.onEvent) await this.config.hooks.onEvent(prepared.event)
    return prepared.rotation
  }

  async getMeta(accessToken: string, tenantId: string): Promise<ApiKeyMeta> {
    try {
      this.#require()
      const id = requireTenantId(tenantId)
      await this.#owner(accessToken, id)
      return publicMeta(await this.keys.findByTenant(id))
    } catch (error) {
      rethrowKeys(error)
    }
  }

  async verify(raw: unknown): Promise<ApiKeyPrincipal> {
    try {
      return await this.#verify(raw)
    } catch (error) {
      rethrowKeys(error)
    }
  }

  async #guard<T>(fn: () => Promise<T>): Promise<T> {
    try {
      return await fn()
    } catch (error) {
      rethrowKeys(error)
    }
  }

  async #rotate(accessToken: string, tenantId: string, context: RequestContext): Promise<{ rotation: ApiKeyRotation; event: AuthvoraEvent }> {
    this.#require()
    const id = requireTenantId(tenantId)
    const verified = await this.#owner(accessToken, id)
    const minted = mintKey()
    const iso = this.config.now().toISOString()
    let createdAt = iso
    const event = makeEvent('api_key.rotated', verified.user.id, iso, { tenantId: id })
    await this.keys.transaction(async () => {
      const existing = await this.keys.findByTenant(id)
      if (existing) {
        createdAt = existing.createdAt
        await this.keys.replace(id, minted.prefix, minted.secretHash, iso)
      } else {
        await this.keys.insert({
          id: randomUUID(),
          tenantId: id,
          prefix: minted.prefix,
          secretHash: minted.secretHash,
          createdAt: iso,
          rotatedAt: iso,
        })
      }
      await this.users.audit(event, context)
    })
    return {
      event,
      rotation: {
        hasKey: true,
        prefix: minted.prefix,
        createdAt,
        rotatedAt: iso,
        apiKey: minted.raw,
      },
    }
  }

  async #verify(raw: unknown): Promise<ApiKeyPrincipal> {
    this.#require()
    const presented = typeof raw === 'string' ? raw.trim() : ''
    const shaped = /^avk_[0-9a-f]{64}$/.test(presented)
    const digest = hashToken(shaped ? presented : DUMMY_MATERIAL)
    if (!shaped) {
      hashesEqual(digest, DUMMY_HASH)
      throw new AuthvoraError('INVALID_API_KEY', 'API key is invalid.')
    }
    const rows = await this.keys.findByPrefix(presented.slice(0, 12))
    let match: { tenantId: string; founderUserId: string } | null = null
    if (rows.length === 0) {
      hashesEqual(digest, DUMMY_HASH)
    } else {
      for (const row of rows) {
        if (hashesEqual(digest, row.secretHash)) match = { tenantId: row.tenantId, founderUserId: row.founderUserId }
      }
    }
    if (!match) throw new AuthvoraError('INVALID_API_KEY', 'API key is invalid.')
    const founder = await this.users.findUserById(match.founderUserId)
    if (!founder || founder.disabled || founder.blacklisted || founder.deletedAt) {
      throw new AuthvoraError('ACCOUNT_DISABLED', 'This account cannot sign in.')
    }
    return match
  }

  async #owner(accessToken: string, tenantId: string) {
    const verified = await this.identity.verifyAccess(accessToken)
    const access = await lookupTenantAccess(this.tenants, verified.user.id, tenantId)
    if (access.kind === 'missing') throw new AuthvoraError('TENANT_NOT_FOUND', 'Tenant not found.')
    if (access.kind !== 'ok' || access.role !== 'owner') throw new AuthvoraError('TENANT_FORBIDDEN', 'Only an owner can use this tenant key.')
    return verified
  }

  #require(): void {
    if (!this.config.features.includes('tenant-api-keys')) {
      throw new AuthvoraError('FEATURE_DISABLED', 'Feature tenant-api-keys is not enabled.')
    }
  }
}

function mintKey(): { raw: string; prefix: string; secretHash: string } {
  const raw = `${KEY_PREFIX}${randomBytes(32).toString('hex')}`
  return { raw, prefix: raw.slice(0, 12), secretHash: hashToken(raw) }
}

function publicMeta(record: ApiKeyRecord | undefined): ApiKeyMeta {
  if (!record) return { hasKey: false, prefix: null, createdAt: null, rotatedAt: null }
  return { hasKey: true, prefix: record.prefix, createdAt: record.createdAt, rotatedAt: record.rotatedAt }
}

function rethrowKeys(error: unknown): never {
  if (isAuthvoraError(error)) throw error
  const message = error instanceof Error ? error.message : String(error)
  if (/no such table|does not exist|doesn't exist/i.test(message) && /authvora_/i.test(message)) {
    throw new AuthvoraError('MIGRATIONS_PENDING', 'Run migrate before using identity methods.')
  }
  throw sanitizeDbError(error)
}
