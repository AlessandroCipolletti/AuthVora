import { randomBytes, randomUUID } from 'node:crypto'
import { jwtSecretProblem, type ResolvedConfig } from '../config.js'
import { isEmailVerificationLockout } from '../email/lockout.js'
import { AuthvoraError, isAuthvoraError, sanitizeDbError } from '../errors.js'
import { hashesEqual, hashToken } from '../identity/jwt.js'
import { IdentityRepository } from '../identity/repository.js'
import type { IdentityService } from '../identity/service.js'
import type { AuthvoraEvent, AuthvoraEventName, VerifiedAccess } from '../identity/types.js'
import { pkceChallenge } from '../oauth/pkce.js'
import type { McpClientRecord, McpRefreshRecord } from './repository.js'
import { McpRepository } from './repository.js'
import { MCP_ACCESS_TTL_SECONDS, MCP_CODE_TTL_SECONDS, MCP_REFRESH_TTL_SECONDS, readMcpAccess, signMcpAccess } from './tokens.js'
import type { McpAccess, McpAuthMethod, McpAuthorizeInput, McpClientRegistration, McpContinueInput, McpRedirect, McpTokenResult } from './types.js'
import {
  assertClientRedirect,
  assertHookRedirect,
  assertTrustedIssuer,
  authorizationServerMetadata,
  canonicalRedirect,
  cleanIssuer,
  clientRedirect,
  continueUrl,
  loginRedirect,
  parseScopeList,
  type McpAuthorizationServerMetadata,
} from './urls.js'

const CLIENT_MESSAGE = 'OAuth client is invalid.'
const PKCE_MESSAGE = 'PKCE verification failed.'
const GRANT_MESSAGE = 'Grant is invalid.'
const REUSED_MESSAGE = 'Refresh token was reused. The grant was revoked.'
const STATE_PATTERN = /^[A-Za-z0-9._~-]{1,512}$/
const CHALLENGE_PATTERN = /^[A-Za-z0-9_-]{43}$/
const VERIFIER_PATTERN = /^[A-Za-z0-9._~-]{43,128}$/
const SESSION_ID_PATTERN = /^[0-9a-f-]{36}$/i

export class McpOAuthService {
  private readonly repo: McpRepository
  private readonly users: IdentityRepository

  constructor(
    store: ConstructorParameters<typeof McpRepository>[0],
    private readonly config: ResolvedConfig,
    private readonly identity: IdentityService,
  ) {
    this.repo = new McpRepository(store)
    this.users = new IdentityRepository(store)
  }

  metadata(issuer: string): McpAuthorizationServerMetadata {
    this.#require()
    return authorizationServerMetadata(this.#issuer(issuer), this.config.mcp.scopes)
  }

  async register(body: unknown): Promise<McpClientRegistration> {
    try {
      return await this.#register(body)
    } catch (error) {
      this.#rethrow(error)
    }
  }

  async authorize(input: McpAuthorizeInput): Promise<McpRedirect> {
    try {
      return await this.#begin(input.issuer, input.query, input.accessToken)
    } catch (error) {
      this.#rethrow(error)
    }
  }

  async continueAuthorization(input: McpContinueInput): Promise<McpRedirect> {
    try {
      this.#require()
      const issuer = this.#issuer(input.issuer)
      assertTrustedIssuer(issuer, this.config.mcp.publicBaseUrl)
      const sessionId = requiredSessionId(input.sessionId)
      const session = await this.repo.findSession(sessionId)
      if (!session || session.expiresAt <= this.config.now().toISOString()) {
        throw new AuthvoraError('MCP_GRANT_INVALID', GRANT_MESSAGE)
      }
      const browser = await this.#browser(input.accessToken)
      if (!browser) return { location: this.#login(issuer, session.id) }
      return await this.#finish(session.id, browser, issuer)
    } catch (error) {
      this.#rethrow(error)
    }
  }

  async token(body: unknown, authorizationHeader?: string): Promise<McpTokenResult> {
    try {
      this.#require()
      const data = record(body)
      const grant = requiredString(data.grant_type, 'INVALID_INPUT', 'Grant type is required.')
      if (grant === 'authorization_code') return await this.#exchangeCode(data, authorizationHeader)
      if (grant === 'refresh_token') return await this.#exchangeRefresh(data, authorizationHeader)
      throw new AuthvoraError('INVALID_INPUT', 'Grant type is not supported.')
    } catch (error) {
      this.#rethrow(error)
    }
  }

  async revoke(body: unknown, authorizationHeader?: string): Promise<Record<string, never>> {
    try {
      this.#require()
      const data = record(body)
      const client = await this.#authenticateClient(data, authorizationHeader)
      const token = requiredString(data.token, 'INVALID_INPUT', 'Token is required.')
      const row = await this.repo.findRefreshByHash(hashToken(token))
      if (!row || row.clientId !== client.clientId || row.revokedAt) return {}
      const at = this.config.now().toISOString()
      await this.repo.revokeFamily(row.familyId, at)
      const event = this.#event('mcp.token_revoked', row.userId, row.clientId, 'revoke')
      await this.users.audit(event)
      await this.#flush([event])
      return {}
    } catch (error) {
      this.#rethrow(error)
    }
  }

  async verifyAccess(token: string): Promise<McpAccess | null> {
    try {
      this.#require()
      const claims = readMcpAccess(token, this.#secret(), this.config.now())
      if (!claims) return null
      const client = await this.repo.findClient(claims.cid)
      if (!client || client.clientId !== claims.cid) return null
      const user = await this.users.findUserById(claims.sub)
      if (!user) return null
      if (user.disabled || user.blacklisted || user.deletedAt) {
        throw new AuthvoraError('ACCOUNT_DISABLED', 'Account is disabled.')
      }
      return {
        userId: user.id,
        clientId: client.clientId,
        scopes: claims.scope.split(' ').filter((scope) => scope.length > 0),
        expiresAt: new Date(claims.exp * 1000).toISOString(),
      }
    } catch (error) {
      this.#rethrow(error)
    }
  }

  async #register(body: unknown): Promise<McpClientRegistration> {
    this.#require()
    const data = record(body)
    const redirectUris = redirectList(data.redirect_uris, this.config.mcp.redirectOrigins)
    const authMethod = authMethodOf(data.token_endpoint_auth_method)
    assertGrantTypes(data.grant_types)
    assertResponseTypes(data.response_types)
    const scopes = requestedScopes(data.scope, this.config.mcp.scopes)
    const now = this.config.now().toISOString()
    const clientId = `avc_${randomBytes(16).toString('hex')}`
    const secret = authMethod === 'none' ? undefined : `avs_${randomBytes(32).toString('hex')}`
    await this.repo.insertClient({
      id: randomUUID(),
      clientId,
      clientName: clientName(data.client_name),
      redirectUris,
      scopes,
      authMethod,
      secretHash: secret ? hashToken(secret) : null,
      createdAt: now,
    })
    const event = this.#event('mcp.client_registered', '', clientId)
    await this.users.audit(event)
    await this.#flush([event])
    const registration: McpClientRegistration = {
      client_id: clientId,
      client_name: clientName(data.client_name),
      redirect_uris: redirectUris,
      scope: scopes.join(' '),
      grant_types: ['authorization_code', 'refresh_token'],
      response_types: ['code'],
      token_endpoint_auth_method: authMethod,
    }
    if (secret) registration.client_secret = secret
    return registration
  }

  async #begin(issuerInput: string, query: Record<string, unknown>, accessToken?: string): Promise<McpRedirect> {
    this.#require()
    const issuer = this.#issuer(issuerInput)
    const responseType = requiredString(query.response_type, 'INVALID_INPUT', 'Response type is required.')
    if (responseType !== 'code') throw new AuthvoraError('INVALID_INPUT', 'Response type is not supported.')
    const clientId = requiredString(query.client_id, 'MCP_CLIENT_INVALID', CLIENT_MESSAGE)
    const client = await this.repo.findClient(clientId)
    if (!client) throw new AuthvoraError('MCP_CLIENT_INVALID', CLIENT_MESSAGE)
    const redirectUri = canonicalRedirect(requiredString(query.redirect_uri, 'INVALID_INPUT', 'Redirect URI is required.'))
    if (!redirectUri || !client.redirectUris.includes(redirectUri)) {
      throw new AuthvoraError('OAUTH_REDIRECT_MISMATCH', 'Redirect URI is not allowed.')
    }
    assertClientRedirect(redirectUri, this.config.mcp.redirectOrigins)
    const method = requiredString(query.code_challenge_method, 'MCP_PKCE_INVALID', PKCE_MESSAGE)
    const challenge = requiredString(query.code_challenge, 'MCP_PKCE_INVALID', PKCE_MESSAGE)
    if (method !== 'S256' || !CHALLENGE_PATTERN.test(challenge)) {
      throw new AuthvoraError('MCP_PKCE_INVALID', PKCE_MESSAGE)
    }
    const state = optionalState(query.state)
    const scopes = requestedScopes(query.scope, client.scopes)
    const resource = optionalResource(query.resource)
    const browser = await this.#browser(accessToken)
    if (!browser && !this.config.mcp.loginUrl) {
      throw new AuthvoraError('INVALID_CONFIG', 'mcp.loginUrl is required to continue without a session.')
    }
    assertTrustedIssuer(issuer, this.config.mcp.publicBaseUrl)
    const now = this.config.now()
    const sessionId = randomUUID()
    await this.repo.insertSession({
      id: sessionId,
      clientId: client.clientId,
      redirectUri,
      codeChallenge: challenge,
      state: state ?? null,
      stateHash: state ? hashToken(state) : null,
      resource,
      scopes,
      expiresAt: new Date(now.getTime() + MCP_CODE_TTL_SECONDS * 1000).toISOString(),
      createdAt: now.toISOString(),
    })
    if (!browser) return { location: this.#login(issuer, sessionId) }
    return this.#finish(sessionId, browser, issuer)
  }

  async #finish(sessionId: string, browser: VerifiedAccess, issuer: string): Promise<McpRedirect> {
    const session = await this.repo.findSession(sessionId)
    if (!session || session.status !== 'pending' || session.expiresAt <= this.config.now().toISOString()) {
      throw new AuthvoraError('MCP_GRANT_INVALID', GRANT_MESSAGE)
    }
    const hook = this.config.hooks.beforeMcpAuthorizeContinue
    if (hook) {
      const lockout = this.config.features.includes('email-verification')
        ? isEmailVerificationLockout(browser.user, this.config.emailVerification, this.config.now())
        : false
      const result = await hook({
        user: browser.user,
        clientId: session.clientId,
        scopes: session.scopes,
        authorizationSessionId: session.id,
        continueUrl: continueUrl(issuer, session.id),
        emailVerificationLockout: lockout,
      })
      const redirect = result && typeof result.redirect === 'string' ? result.redirect.trim() : ''
      if (redirect) return { location: assertHookRedirect(redirect, this.config.mcp.redirectOrigins) }
    }
    const code = `avm_${randomBytes(32).toString('hex')}`
    const at = this.config.now().toISOString()
    const stored = await this.repo.authorizeSession(session.id, browser.user.id, hashToken(code), at)
    if (!stored) throw new AuthvoraError('MCP_GRANT_INVALID', GRANT_MESSAGE)
    return { location: clientRedirect(session.redirectUri, code, session.state) }
  }

  async #exchangeCode(data: Record<string, unknown>, authorizationHeader?: string): Promise<McpTokenResult> {
    const client = await this.#authenticateClient(data, authorizationHeader)
    const code = requiredString(data.code, 'MCP_GRANT_INVALID', GRANT_MESSAGE)
    const redirectUri = canonicalRedirect(requiredString(data.redirect_uri, 'INVALID_INPUT', 'Redirect URI is required.'))
    if (!redirectUri) throw new AuthvoraError('INVALID_INPUT', 'Redirect URI is invalid.')
    const verifier = requiredString(data.code_verifier, 'MCP_PKCE_INVALID', PKCE_MESSAGE)
    const session = await this.repo.findSessionByCodeHash(hashToken(code))
    if (
      !session ||
      !session.codeHash ||
      !hashesEqual(session.codeHash, hashToken(code)) ||
      session.clientId !== client.clientId ||
      session.redirectUri !== redirectUri ||
      session.status !== 'authorized' ||
      session.consumedAt ||
      !session.userId ||
      session.expiresAt <= this.config.now().toISOString()
    ) {
      throw new AuthvoraError('MCP_GRANT_INVALID', GRANT_MESSAGE)
    }
    if (!pkceMatches(verifier, session.codeChallenge)) throw new AuthvoraError('MCP_PKCE_INVALID', PKCE_MESSAGE)
    const userId = session.userId
    if (!userId) throw new AuthvoraError('MCP_GRANT_INVALID', GRANT_MESSAGE)
    const scopes = await this.#finalScopes(userId, client.clientId, session.scopes)
    const at = this.config.now().toISOString()
    const events: AuthvoraEvent[] = []
    let issued: McpTokenResult | undefined
    await this.repo.transaction(async () => {
      await this.#requireActive(userId)
      const consumed = await this.repo.consumeSession(session.id, at)
      if (!consumed) throw new AuthvoraError('MCP_GRANT_INVALID', GRANT_MESSAGE)
      issued = await this.#insertTokens({ clientId: client.clientId, userId, scopes, reason: 'authorization_code' }, events)
    })
    await this.#flush(events)
    if (!issued) throw new AuthvoraError('MCP_GRANT_INVALID', GRANT_MESSAGE)
    return issued
  }

  async #exchangeRefresh(data: Record<string, unknown>, authorizationHeader?: string): Promise<McpTokenResult> {
    const client = await this.#authenticateClient(data, authorizationHeader)
    const refresh = requiredString(data.refresh_token, 'MCP_GRANT_INVALID', GRANT_MESSAGE)
    const at = this.config.now().toISOString()
    const events: AuthvoraEvent[] = []
    let issued: McpTokenResult | undefined
    let reused: McpRefreshRecord | undefined
    await this.repo.transaction(async () => {
      const row = await this.repo.findRefreshByHash(hashToken(refresh))
      if (!row || !hashesEqual(row.tokenHash, hashToken(refresh)) || row.clientId !== client.clientId) return
      if (row.rotatedAt && !row.revokedAt) {
        await this.repo.revokeFamily(row.familyId, at)
        reused = row
        return
      }
      if (row.revokedAt || row.expiresAt <= at) return
      await this.#requireActive(row.userId)
      const claimed = await this.repo.markRotated(row.id, at, at)
      if (!claimed) {
        const again = await this.repo.findRefreshByHash(hashToken(refresh))
        if (again?.rotatedAt && !again.revokedAt) {
          await this.repo.revokeFamily(again.familyId, at)
          reused = again
        }
        return
      }
      const scopes = await this.#finalScopes(row.userId, client.clientId, narrowedScopes(data.scope, row.scopes))
      issued = await this.#insertTokens(
        {
          clientId: client.clientId,
          userId: row.userId,
          scopes,
          familyId: row.familyId,
          replacedRowId: row.id,
          reason: 'refresh_token',
        },
        events,
      )
    })
    if (reused) await this.#reuse(reused)
    await this.#flush(events)
    if (!issued) throw new AuthvoraError('MCP_GRANT_INVALID', GRANT_MESSAGE)
    return issued
  }

  async #insertTokens(
    input: {
      clientId: string
      userId: string
      scopes: string[]
      familyId?: string
      replacedRowId?: string
      reason: 'authorization_code' | 'refresh_token'
    },
    events: AuthvoraEvent[],
  ): Promise<McpTokenResult> {
    const now = this.config.now()
    const iat = Math.floor(now.getTime() / 1000)
    const refresh = `avr_${randomBytes(32).toString('hex')}`
    const refreshId = randomUUID()
    await this.repo.insertRefresh({
      id: refreshId,
      tokenHash: hashToken(refresh),
      familyId: input.familyId ?? randomUUID(),
      clientId: input.clientId,
      userId: input.userId,
      scopes: input.scopes,
      expiresAt: new Date(now.getTime() + MCP_REFRESH_TTL_SECONDS * 1000).toISOString(),
      createdAt: now.toISOString(),
    })
    if (input.replacedRowId) await this.repo.setReplacedBy(input.replacedRowId, refreshId)
    const event = this.#event('mcp.token_issued', input.userId, input.clientId, input.reason)
    await this.users.audit(event)
    events.push(event)
    return {
      access_token: signMcpAccess({ sub: input.userId, cid: input.clientId, scope: input.scopes.join(' '), iat, jti: randomUUID() }, this.#secret()),
      token_type: 'Bearer',
      expires_in: MCP_ACCESS_TTL_SECONDS,
      refresh_token: refresh,
      scope: input.scopes.join(' '),
    }
  }

  async #reuse(row: McpRefreshRecord): Promise<never> {
    const event = this.#event('mcp.token_revoked', row.userId, row.clientId, 'refresh_reuse')
    await this.users.audit(event)
    await this.#flush([event])
    throw new AuthvoraError('MCP_GRANT_REUSED', REUSED_MESSAGE)
  }

  async #requireActive(userId: string): Promise<void> {
    const user = await this.users.findUserById(userId)
    if (!user || user.disabled || user.blacklisted || user.deletedAt) {
      throw new AuthvoraError('ACCOUNT_DISABLED', 'Account is disabled.')
    }
  }

  async #authenticateClient(data: Record<string, unknown>, authorizationHeader?: string): Promise<McpClientRecord> {
    const basic = basicCredentials(authorizationHeader)
    const bodyId = optionalString(data.client_id)
    const bodySecret = optionalString(data.client_secret)
    const clientId = basic?.id ?? bodyId
    if (!clientId) throw new AuthvoraError('MCP_CLIENT_INVALID', CLIENT_MESSAGE)
    if (basic?.id && bodyId && basic.id !== bodyId) throw new AuthvoraError('MCP_CLIENT_INVALID', CLIENT_MESSAGE)
    const client = await this.repo.findClient(clientId)
    if (!client) throw new AuthvoraError('MCP_CLIENT_INVALID', CLIENT_MESSAGE)
    if (client.authMethod === 'none') {
      if (bodySecret || basic?.secret) throw new AuthvoraError('MCP_CLIENT_INVALID', CLIENT_MESSAGE)
      return client
    }
    const secret = client.authMethod === 'client_secret_basic' ? basic?.secret : bodySecret
    if (client.authMethod === 'client_secret_basic' && bodySecret) throw new AuthvoraError('MCP_CLIENT_INVALID', CLIENT_MESSAGE)
    if (client.authMethod === 'client_secret_post' && basic?.secret) throw new AuthvoraError('MCP_CLIENT_INVALID', CLIENT_MESSAGE)
    if (!secret || !client.secretHash || !hashesEqual(hashToken(secret), client.secretHash)) {
      throw new AuthvoraError('MCP_CLIENT_INVALID', CLIENT_MESSAGE)
    }
    return client
  }

  async #finalScopes(userId: string, clientId: string, requested: string[]): Promise<string[]> {
    const hook = this.config.hooks.mcpScopes
    if (!hook) return requested
    const returned = await hook({ userId, clientId, requested })
    if (!returned) return requested
    const allowed = new Set(requested)
    const next: string[] = []
    for (const scope of returned) {
      if (typeof scope !== 'string' || !allowed.has(scope) || next.includes(scope)) continue
      next.push(scope)
    }
    return next
  }

  async #browser(accessToken: string | undefined): Promise<VerifiedAccess | null> {
    const token = accessToken?.trim() ?? ''
    if (!token) return null
    try {
      return await this.identity.verifyAccess(token)
    } catch (error) {
      if (isAuthvoraError(error) && (error.code === 'SESSION_EXPIRED' || error.code === 'SESSION_REVOKED')) return null
      throw error
    }
  }

  #login(issuer: string, sessionId: string): string {
    const loginUrl = this.config.mcp.loginUrl
    if (!loginUrl) throw new AuthvoraError('INVALID_CONFIG', 'mcp.loginUrl is required to continue without a session.')
    return loginRedirect(loginUrl, continueUrl(issuer, sessionId))
  }

  #issuer(value: string): string {
    const issuer = cleanIssuer(value)
    if (!issuer) throw new AuthvoraError('INVALID_CONFIG', 'MCP public base URL is required.')
    return issuer
  }

  #secret(): string {
    const secret = this.config.jwtSecret
    const problem = jwtSecretProblem(secret)
    if (problem && (this.config.mode !== 'test' || problem === 'missing')) {
      throw new AuthvoraError(
        problem === 'weak' ? 'JWT_SECRET_WEAK' : 'JWT_SECRET_MISSING',
        problem === 'weak' ? 'AUTHVORA_JWT_SECRET is too short or too easy to guess.' : 'AUTHVORA_JWT_SECRET is required.',
      )
    }
    if (!secret) throw new AuthvoraError('JWT_SECRET_MISSING', 'AUTHVORA_JWT_SECRET is required.')
    return secret
  }

  #require(): void {
    if (!this.config.features.includes('mcp-oauth')) {
      throw new AuthvoraError('FEATURE_DISABLED', 'Feature mcp-oauth is not enabled.')
    }
  }

  #event(event: AuthvoraEventName, userId: string, clientId: string, reason?: string): AuthvoraEvent {
    return {
      schemaVersion: 1,
      eventId: randomUUID(),
      event,
      timestamp: this.config.now().toISOString(),
      userId,
      clientId,
      reason,
    }
  }

  async #flush(events: AuthvoraEvent[]): Promise<void> {
    if (!this.config.hooks.onEvent) return
    for (const event of events) await this.config.hooks.onEvent(event)
  }

  #rethrow(error: unknown): never {
    if (isAuthvoraError(error)) throw error
    throw sanitizeDbError(error)
  }
}

function record(body: unknown): Record<string, unknown> {
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    throw new AuthvoraError('INVALID_INPUT', 'Request body must be a JSON object.')
  }
  return body as Record<string, unknown>
}

function optionalString(value: unknown): string | undefined {
  if (typeof value !== 'string') return undefined
  const trimmed = value.trim()
  return trimmed.length > 0 ? trimmed : undefined
}

function requiredString(value: unknown, code: string, message: string): string {
  const parsed = optionalString(value)
  if (!parsed) throw new AuthvoraError(code, message)
  return parsed
}

function clientName(value: unknown): string | null {
  if (typeof value !== 'string') return null
  let cleaned = ''
  for (const char of value) {
    const code = char.charCodeAt(0)
    if (code < 32 || code === 127) continue
    cleaned += char
  }
  const trimmed = cleaned.trim().slice(0, 80)
  return trimmed || null
}

function redirectList(value: unknown, origins: readonly string[]): string[] {
  const items = listed(value)
  if (!items || items.length === 0 || items.length > 8) {
    throw new AuthvoraError('INVALID_INPUT', 'redirect_uris is required.')
  }
  const uris: string[] = []
  for (const item of items) {
    if (typeof item !== 'string') throw new AuthvoraError('INVALID_INPUT', 'Redirect URI is invalid.')
    const canonical = assertClientRedirect(item, origins)
    if (!uris.includes(canonical)) uris.push(canonical)
  }
  return uris
}

function authMethodOf(value: unknown): McpAuthMethod {
  if (value === undefined || value === 'none') return 'none'
  if (value === 'client_secret_basic' || value === 'client_secret_post') return value
  throw new AuthvoraError('INVALID_INPUT', 'Token endpoint auth method is not supported.')
}

function assertGrantTypes(value: unknown): void {
  if (value === undefined) return
  const items = listed(value)
  if (!items || items.length === 0) throw new AuthvoraError('INVALID_INPUT', 'Grant type is not supported.')
  const allowed = new Set(['authorization_code', 'refresh_token'])
  for (const item of items) {
    if (typeof item !== 'string' || !allowed.has(item)) throw new AuthvoraError('INVALID_INPUT', 'Grant type is not supported.')
  }
}

function assertResponseTypes(value: unknown): void {
  if (value === undefined) return
  const items = listed(value)
  if (!items || items.length !== 1 || items[0] !== 'code') {
    throw new AuthvoraError('INVALID_INPUT', 'Response type is not supported.')
  }
}

function listed(value: unknown): unknown[] | undefined {
  if (Array.isArray(value)) return value
  if (typeof value !== 'string') return undefined
  const trimmed = value.trim()
  if (!trimmed) return []
  if (trimmed.startsWith('[')) {
    try {
      const parsed: unknown = JSON.parse(trimmed)
      if (Array.isArray(parsed)) return parsed
    } catch {
      return [trimmed]
    }
  }
  return trimmed.split(/[\s,]+/).filter((item) => item.length > 0)
}

function requestedScopes(value: unknown, allowed: readonly string[]): string[] {
  if (value === undefined || (typeof value === 'string' && value.trim() === '')) return [...allowed]
  if (typeof value !== 'string') throw new AuthvoraError('INVALID_INPUT', 'Scope is invalid.')
  const requested = parseScopeList(value, 'INVALID_INPUT')
  for (const scope of requested) {
    if (!allowed.includes(scope)) throw new AuthvoraError('INVALID_INPUT', 'Scope is not allowed.')
  }
  return requested
}

function narrowedScopes(value: unknown, allowed: readonly string[]): string[] {
  if (value === undefined || (typeof value === 'string' && value.trim() === '')) return [...allowed]
  return requestedScopes(value, allowed)
}

function optionalState(value: unknown): string | undefined {
  if (value === undefined || value === null || value === '') return undefined
  if (typeof value !== 'string' || !STATE_PATTERN.test(value)) throw new AuthvoraError('INVALID_INPUT', 'State is invalid.')
  return value
}

function optionalResource(value: unknown): string | null {
  if (value === undefined || value === null || value === '') return null
  if (typeof value !== 'string') throw new AuthvoraError('INVALID_INPUT', 'Resource is invalid.')
  const canonical = canonicalRedirect(value)
  if (!canonical) throw new AuthvoraError('INVALID_INPUT', 'Resource is invalid.')
  const url = new URL(canonical)
  if (url.protocol === 'http:' && !loopbackHost(url.hostname)) {
    throw new AuthvoraError('INVALID_INPUT', 'Resource is invalid.')
  }
  return canonical
}

function requiredSessionId(value: string): string {
  const id = value.trim()
  if (!SESSION_ID_PATTERN.test(id)) throw new AuthvoraError('MCP_GRANT_INVALID', GRANT_MESSAGE)
  return id
}

function loopbackHost(hostname: string): boolean {
  const host = hostname.replace(/^\[|\]$/g, '').toLowerCase()
  return host === 'localhost' || host === '127.0.0.1' || host === '::1'
}

function pkceMatches(verifier: string, challenge: string): boolean {
  if (!VERIFIER_PATTERN.test(verifier) || !CHALLENGE_PATTERN.test(challenge)) return false
  return hashesEqual(pkceChallenge(verifier), challenge)
}

function basicCredentials(header: string | undefined): { id: string; secret: string } | null {
  if (!header) return null
  const match = /^Basic\s+([A-Za-z0-9+/=_-]+)$/i.exec(header.trim())
  if (!match?.[1] || /^Bearer\s+/i.test(header)) return null
  let decoded = ''
  try {
    decoded = Buffer.from(match[1], 'base64').toString('utf8')
  } catch {
    return null
  }
  const split = decoded.indexOf(':')
  if (split <= 0) return null
  return { id: decoded.slice(0, split), secret: decoded.slice(split + 1) }
}
