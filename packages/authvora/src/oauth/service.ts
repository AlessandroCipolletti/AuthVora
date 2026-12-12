import { randomUUID } from 'node:crypto'
import type { ResolvedConfig } from '../config.js'
import { AuthvoraError, isAuthvoraError, sanitizeDbError } from '../errors.js'
import { hashToken } from '../identity/jwt.js'
import { IdentityRepository } from '../identity/repository.js'
import { IdentityService } from '../identity/service.js'
import type { AuthvoraEvent, AuthvoraUser, IssuedSession, RequestContext } from '../identity/types.js'
import type { AuthvoraStore } from '../storage/store.js'
import type { TenantEffect } from '../tenancy/lifecycle.js'
import { primaryFactorCount } from '../factors/count.js'
import { LOGIN_METHOD_FEATURE } from '../features/registry.js'
import { assertOAuthLogin, oauthStatus } from './login-methods.js'
import { createPkce, randomSecret } from './pkce.js'
import { buildAuthorizeUrl, exchangeCode } from './providers.js'
import { OAuthRepository, type OAuthStateRecord } from './repository.js'
import type {
  OAuthAuthorizeInput,
  OAuthCallbackInput,
  OAuthCallbackResult,
  OAuthProfile,
  OAuthProviderId,
  OAuthProviderStatus,
} from './types.js'
import { isOAuthProviderId } from './types.js'

const STATE_TTL_MS = 10 * 60 * 1000
const EXCHANGE_TTL_MS = 60 * 1000
const ACCOUNT_DISABLED_MESSAGE = 'This account cannot sign in.'

export class OAuthService {
  private readonly repo: OAuthRepository
  private readonly users: IdentityRepository

  constructor(
    private readonly store: AuthvoraStore,
    private readonly config: ResolvedConfig,
    private readonly identity: IdentityService,
  ) {
    this.repo = new OAuthRepository(store)
    this.users = new IdentityRepository(store)
  }

  status(provider: string): OAuthProviderStatus {
    return oauthStatus(this.config, provider)
  }

  async authorize(provider: string, input: OAuthAuthorizeInput = {}): Promise<{ authorizationUrl: string }> {
    const id = this.#provider(provider)
    assertOAuthLogin(this.config, id)
    const redirectUri = chooseRedirect(input.redirectUri, this.config.oauth[id].redirectUris)
    const returnUrl = chooseReturn(input.returnUrl, this.config.oauth.returnUrls)
    let linkUserId: string | null = null
    if (input.linkAccessToken) {
      const verified = await this.identity.verifyAccess(input.linkAccessToken)
      linkUserId = verified.user.id
    }
    const state = randomSecret()
    const pkce = createPkce()
    const nonce = id === 'google' || id === 'apple' ? randomSecret() : null
    const now = this.config.now()
    const iso = now.toISOString()
    const clientId = this.config.oauth[id].clientId
    if (!clientId) throw new AuthvoraError('LOGIN_METHOD_DISABLED', `Login method ${id} is not enabled.`)
    try {
      await this.repo.insertState({
        id: randomUUID(),
        provider: id,
        stateHash: hashToken(state),
        codeVerifier: pkce.verifier,
        nonce,
        redirectUri,
        returnUrl,
        acceptedTerms: input.acceptedTermsAndPrivacy === true,
        linkUserId,
        expiresAt: new Date(now.getTime() + STATE_TTL_MS).toISOString(),
        createdAt: iso,
      })
    } catch (error) {
      rethrowStorage(error)
    }
    this.config.oauth.transport?.bindAuthorization?.({
      provider: id,
      clientId,
      redirectUri,
      nonce: nonce ?? undefined,
      codeChallenge: pkce.challenge,
    })
    return {
      authorizationUrl: buildAuthorizeUrl(id, {
        clientId,
        redirectUri,
        state,
        codeChallenge: pkce.challenge,
        nonce: nonce ?? undefined,
      }),
    }
  }

  async callback(provider: string, input: OAuthCallbackInput = {}): Promise<OAuthCallbackResult> {
    const id = this.#provider(provider)
    assertOAuthLogin(this.config, id)
    const rawState = cleanState(input.state)
    if (!rawState) throw new AuthvoraError('OAUTH_STATE_INVALID', 'OAuth state is invalid.')
    const now = this.config.now()
    const iso = now.toISOString()
    let taken: OAuthStateRecord | undefined
    try {
      taken = await this.repo.takeState(id, hashToken(rawState), iso)
    } catch (error) {
      rethrowStorage(error)
    }
    if (!taken) throw new AuthvoraError('OAUTH_STATE_INVALID', 'OAuth state is invalid.')
    const stateRecord = taken
    const returnUrl = stateRecord.returnUrl
    try {
      if ((id === 'google' || id === 'apple') && !stateRecord.nonce) {
        throw new AuthvoraError('OAUTH_STATE_INVALID', 'OAuth state is invalid.')
      }
      if (!this.config.oauth[id].redirectUris.includes(stateRecord.redirectUri)) {
        throw new AuthvoraError('OAUTH_REDIRECT_MISMATCH', 'Redirect URI is not allowed.')
      }
      const echoed = echoedRedirect(input.redirectUri)
      if (echoed && echoed !== stateRecord.redirectUri) {
        throw new AuthvoraError('OAUTH_REDIRECT_MISMATCH', 'Redirect URI is not allowed.')
      }
      if (input.error) throw new AuthvoraError('OAUTH_DENIED', 'The provider denied the sign-in.')
      const code = cleanCode(input.code)
      if (!code) throw new AuthvoraError('OAUTH_CODE_INVALID', 'OAuth sign-in could not be completed.')
      let profile = await exchangeCode(id, {
        code,
        redirectUri: stateRecord.redirectUri,
        codeVerifier: stateRecord.codeVerifier,
        nonce: stateRecord.nonce ?? undefined,
        now,
        transport: this.config.oauth.transport,
        settings: this.config.oauth,
      })
      profile = mergeAppleUser(id, profile, input.user)
      profile = {
        ...profile,
        subject: cleanSubject(profile.subject),
        email: normalizeEmail(profile.email),
        givenName: clipName(profile.givenName),
        familyName: clipName(profile.familyName),
      }
      const exchange = randomSecret()
      const effects: TenantEffect[] = []
      const outcome = await this.repo.transaction(async () => {
        const resolved = await this.#resolveUser(id, profile, stateRecord, iso)
        await this.repo.insertExchange({
          id: randomUUID(),
          provider: id,
          codeHash: hashToken(exchange),
          userId: resolved.user.id,
          expiresAt: new Date(now.getTime() + EXCHANGE_TTL_MS).toISOString(),
          createdAt: iso,
        })
        for (const event of resolved.events) await this.users.audit(event, input.context ?? {})
        if (resolved.created) {
          const extra = await this.identity.provisionPersonalTenant(resolved.user, input.context ?? {}, effects)
          resolved.events.push(...extra)
        }
        return resolved
      })
      await this.#flush(outcome.events, outcome.created ? outcome.user : undefined, effects)
      if (returnUrl) {
        const location = new URL(returnUrl)
        location.searchParams.set('code', exchange)
        location.searchParams.set('state', rawState)
        return { type: 'redirect', location: location.toString() }
      }
      return { type: 'json', body: { exchangeCode: exchange, provider: id, state: rawState } }
    } catch (error) {
      attachReturn(error, returnUrl, rawState)
    }
  }

  async exchange(provider: string, code: unknown, context: RequestContext = {}): Promise<IssuedSession> {
    const id = this.#provider(provider)
    assertOAuthLogin(this.config, id)
    const raw = cleanCode(code)
    if (!raw) throw new AuthvoraError('OAUTH_CODE_INVALID', 'OAuth sign-in could not be completed.')
    const nowIso = this.config.now().toISOString()
    let taken
    try {
      taken = await this.repo.takeExchange(id, hashToken(raw), nowIso)
    } catch (error) {
      rethrowStorage(error)
    }
    if (taken.status === 'reused') throw new AuthvoraError('OAUTH_CODE_REUSED', 'OAuth sign-in code was already used.')
    if (taken.status !== 'ok') throw new AuthvoraError('OAUTH_CODE_INVALID', 'OAuth sign-in could not be completed.')
    const user = await this.users.findUserById(taken.userId)
    if (!user) throw new AuthvoraError('OAUTH_CODE_INVALID', 'OAuth sign-in could not be completed.')
    return this.identity.finishPrimaryAuth(user, ['oauth', id], context)
  }

  async unlink(provider: string, accessToken: string, context: RequestContext = {}): Promise<{ ok: true }> {
    const id = this.#provider(provider)
    const feature = LOGIN_METHOD_FEATURE[id]
    if (!this.config.features.includes(feature)) {
      throw new AuthvoraError('FEATURE_DISABLED', `Feature ${feature} is not enabled.`)
    }
    const verified = await this.identity.verifyAccess(accessToken)
    const iso = this.config.now().toISOString()
    let event: AuthvoraEvent | undefined
    try {
      await this.repo.transaction(async () => {
        const providers = await this.repo.listProviders(verified.user.id)
        if (!providers.includes(id)) throw new AuthvoraError('NOT_FOUND', 'OAuth identity was not found.')
        const remaining = await primaryFactorCount(this.store, this.config, verified.user.id, { oauthProvider: id })
        if (remaining < 1) throw new AuthvoraError('CANNOT_UNLINK_LAST_FACTOR', 'Cannot remove the last sign-in method.')
        await this.repo.deleteIdentity(verified.user.id, id)
        event = this.#event('oauth.unlinked', verified.user.id, iso, { provider: id })
        await this.users.audit(event, context)
      })
    } catch (error) {
      rethrowStorage(error)
    }
    if (event) await this.#flush([event])
    return { ok: true }
  }

  async #resolveUser(
    provider: OAuthProviderId,
    profile: OAuthProfile,
    state: OAuthStateRecord,
    iso: string,
  ): Promise<{ user: AuthvoraUser; created: boolean; events: AuthvoraEvent[] }> {
    if (provider === 'github' && !profile.email) {
      throw new AuthvoraError('OAUTH_EMAIL_REQUIRED', 'The provider did not return a usable email address.')
    }
    const existing = await this.repo.findIdentity(provider, profile.subject)
    if (state.linkUserId) return this.#link(provider, profile, state.linkUserId, existing, iso)
    if (existing) return this.#loginExisting(profile, existing, iso)
    if (!profile.email) throw new AuthvoraError('OAUTH_EMAIL_REQUIRED', 'The provider did not return a usable email address.')
    if (this.config.signupMode === 'inviteOnly') throw new AuthvoraError('SIGNUP_INVITE_ONLY', 'Signup requires an invite.')
    if (this.config.requireAcceptedTerms && !state.acceptedTerms) {
      throw new AuthvoraError('LEGAL_ACCEPTANCE_REQUIRED', 'Terms and privacy acceptance is required.')
    }
    const owner = await this.users.findUserByEmail(profile.email)
    if (owner) throw new AuthvoraError('OAUTH_EMAIL_IN_USE', 'An account with that email already exists.')
    const user: AuthvoraUser = {
      id: randomUUID(),
      email: profile.email,
      firstName: profile.givenName,
      lastName: profile.familyName,
      preferredLanguage: null,
      termsAcceptedAt: state.acceptedTerms ? iso : null,
      emailVerifiedAt: profile.emailVerified ? iso : null,
      disabled: false,
      deletedAt: null,
      blacklisted: false,
      isAdmin: false,
      createdAt: iso,
      updatedAt: iso,
    }
    await this.users.insertUser({
      id: user.id,
      email: user.email,
      firstName: user.firstName,
      lastName: user.lastName,
      preferredLanguage: null,
      termsAcceptedAt: user.termsAcceptedAt,
      emailVerifiedAt: user.emailVerifiedAt,
      verificationTokenHash: null,
      verificationExpiresAt: null,
      verificationSentAt: null,
      createdAt: iso,
    })
    await this.repo.insertIdentity({
      id: randomUUID(),
      userId: user.id,
      provider,
      subject: profile.subject,
      email: profile.email,
      createdAt: iso,
    })
    const events = [
      this.#event('user.created', user.id, iso, { email: user.email }),
      this.#event('oauth.linked', user.id, iso, { provider }),
    ]
    return { user, created: true, events }
  }

  async #link(
    provider: OAuthProviderId,
    profile: OAuthProfile,
    userId: string,
    existing: { id: string; userId: string; email: string | null } | undefined,
    iso: string,
  ): Promise<{ user: AuthvoraUser; created: boolean; events: AuthvoraEvent[] }> {
    const user = await this.#activeUser(userId)
    if (existing && existing.userId !== user.id) {
      throw new AuthvoraError('OAUTH_IDENTITY_IN_USE', 'That provider account is already linked.')
    }
    const events: AuthvoraEvent[] = []
    if (!existing) {
      const mine = await this.repo.findUserProvider(user.id, provider)
      if (mine && mine.subject !== profile.subject) {
        throw new AuthvoraError('OAUTH_IDENTITY_IN_USE', 'That provider account is already linked.')
      }
      if (!mine) {
        await this.repo.insertIdentity({
          id: randomUUID(),
          userId: user.id,
          provider,
          subject: profile.subject,
          email: profile.email,
          createdAt: iso,
        })
        events.push(this.#event('oauth.linked', user.id, iso, { provider }))
      }
    } else if (profile.email && profile.email !== existing.email) {
      await this.repo.updateIdentityEmail(existing.id, profile.email, iso)
    }
    return { user, created: false, events }
  }

  async #loginExisting(
    profile: OAuthProfile,
    existing: { id: string; userId: string; email: string | null },
    iso: string,
  ): Promise<{ user: AuthvoraUser; created: boolean; events: AuthvoraEvent[] }> {
    const user = await this.#activeUser(existing.userId)
    if (profile.email && profile.email !== existing.email) {
      await this.repo.updateIdentityEmail(existing.id, profile.email, iso)
    }
    return { user, created: false, events: [] }
  }

  async #activeUser(userId: string): Promise<AuthvoraUser> {
    const user = await this.users.findUserById(userId)
    if (!user || !accountActive(user)) throw new AuthvoraError('ACCOUNT_DISABLED', ACCOUNT_DISABLED_MESSAGE)
    return user
  }

  #provider(value: string): OAuthProviderId {
    if (!isOAuthProviderId(value)) throw new AuthvoraError('NOT_FOUND', 'Not found.')
    return value
  }

  async #flush(events: AuthvoraEvent[], created?: AuthvoraUser, effects: TenantEffect[] = []): Promise<void> {
    try {
      if (this.config.hooks.onEvent) {
        for (const event of events) await this.config.hooks.onEvent(event)
      }
      if (created && this.config.hooks.onUserCreated) await this.config.hooks.onUserCreated(created)
    } finally {
      await this.identity.runTenantEffects(effects)
    }
  }

  #event(event: AuthvoraEvent['event'], userId: string, timestamp: string, extra: Partial<AuthvoraEvent> = {}): AuthvoraEvent {
    return { schemaVersion: 1, eventId: randomUUID(), event, timestamp, userId, ...extra }
  }
}

function chooseRedirect(requested: string | undefined, allowed: readonly string[]): string {
  if (allowed.length === 0) throw new AuthvoraError('LOGIN_METHOD_DISABLED', 'Login method is not enabled.')
  if (requested === undefined || requested.trim() === '') {
    const first = allowed[0]
    if (!first) throw new AuthvoraError('LOGIN_METHOD_DISABLED', 'Login method is not enabled.')
    return first
  }
  const value = requested.trim()
  if (!allowed.includes(value)) throw new AuthvoraError('OAUTH_REDIRECT_MISMATCH', 'Redirect URI is not allowed.')
  return value
}

function echoedRedirect(value: unknown): string | undefined {
  if (typeof value !== 'string') return undefined
  const trimmed = value.trim()
  return trimmed.length > 0 ? trimmed : undefined
}

function chooseReturn(requested: string | undefined, allowed: readonly string[]): string | null {
  if (requested === undefined || requested.trim() === '') return null
  const value = requested.trim()
  if (!allowed.includes(value)) throw new AuthvoraError('OPEN_REDIRECT', 'Return URL is not allowed.')
  return value
}

function mergeAppleUser(provider: OAuthProviderId, profile: OAuthProfile, raw: string | undefined): OAuthProfile {
  if (provider !== 'apple' || !raw || raw.length > 4000) return profile
  let parsed: unknown
  try {
    parsed = JSON.parse(raw)
  } catch {
    return profile
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return profile
  const record = parsed as Record<string, unknown>
  const name = record.name && typeof record.name === 'object' && !Array.isArray(record.name) ? (record.name as Record<string, unknown>) : {}
  const email = profile.email ?? (typeof record.email === 'string' ? record.email : null)
  return {
    ...profile,
    email,
    emailVerified: profile.email ? profile.emailVerified : Boolean(email),
    givenName: typeof name.firstName === 'string' ? name.firstName : profile.givenName,
    familyName: typeof name.lastName === 'string' ? name.lastName : profile.familyName,
  }
}

function attachReturn(error: unknown, returnUrl: string | null, state: string): never {
  if (!isAuthvoraError(error)) rethrowStorage(error)
  if (!returnUrl) throw error
  const url = new URL(returnUrl)
  url.searchParams.set('error', error.code)
  url.searchParams.set('state', state)
  throw new AuthvoraError(error.code, error.message, { redirectLocation: url.toString() })
}

function cleanState(value: unknown): string | undefined {
  if (typeof value !== 'string') return undefined
  const state = value.trim()
  if (!/^[A-Za-z0-9_-]{20,200}$/.test(state)) return undefined
  return state
}

function cleanCode(value: unknown): string | undefined {
  if (typeof value !== 'string') return undefined
  const code = value.trim()
  if (code.length < 1 || code.length > 2048 || /\s/.test(code) || code.includes('\0')) return undefined
  return code
}

function cleanSubject(value: string): string {
  const subject = value.trim()
  if (!/^[A-Za-z0-9._-]{1,255}$/.test(subject)) {
    throw new AuthvoraError('OAUTH_TOKEN_INVALID', 'OAuth token is invalid.')
  }
  return subject
}

function normalizeEmail(value: string | null): string | null {
  if (!value) return null
  const email = value.trim().toLowerCase()
  if (email.length < 3 || email.length > 320) return null
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return null
  return email
}

function clipName(value: string | null): string | null {
  if (!value) return null
  const trimmed = value.trim()
  if (!trimmed) return null
  return trimmed.slice(0, 200)
}

function accountActive(user: AuthvoraUser): boolean {
  return !user.disabled && !user.blacklisted && user.deletedAt === null
}

function rethrowStorage(error: unknown): never {
  if (isAuthvoraError(error)) throw error
  const message = error instanceof Error ? error.message : String(error)
  if (/unique|duplicate/i.test(message) && /authvora_oauth_identities/i.test(message)) {
    throw new AuthvoraError('OAUTH_IDENTITY_IN_USE', 'That provider account is already linked.')
  }
  if (/unique|duplicate/i.test(message) && /email/i.test(message)) {
    throw new AuthvoraError('OAUTH_EMAIL_IN_USE', 'An account with that email already exists.')
  }
  if (/no such table|does not exist|doesn't exist/i.test(message) && /authvora_/i.test(message)) {
    throw new AuthvoraError('MIGRATIONS_PENDING', 'Run migrate before using identity methods.')
  }
  throw sanitizeDbError(error)
}
