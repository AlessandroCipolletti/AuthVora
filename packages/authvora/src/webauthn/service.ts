import { randomBytes, randomUUID } from 'node:crypto'
import type { ResolvedConfig } from '../config.js'
import { deliverMail } from '../mail/deliver.js'
import { primaryFactorCount } from '../factors/count.js'
import { AuthvoraError, isAuthvoraError, sanitizeDbError } from '../errors.js'
import { hashToken } from '../identity/jwt.js'
import { IdentityRepository } from '../identity/repository.js'
import type { IdentityService } from '../identity/service.js'
import type { AuthvoraEvent, AuthvoraMail, AuthvoraUser, IssuedSession, RequestContext } from '../identity/types.js'
import type { AuthvoraStore } from '../storage/store.js'
import type { TenantEffect } from '../tenancy/lifecycle.js'
import {
  CHALLENGE_TTL_MS,
  WEBAUTHN_TIMEOUT_MS,
  aaguidText,
  assertCeremony,
  bytesFromBase64Url,
  counterAccepts,
  parseAuthData,
  parseClientData,
  parseNoneAttestation,
  publicKeyFromCose,
  verifyWebAuthnSignature,
  webauthnInvalid,
} from './ceremony.js'
import { WebAuthnRepository, type CredentialRecord } from './repository.js'

export interface PasskeySummary {
  id: string
  credentialId: string
  nickname: string | null
  transports: string[]
  aaguid: string | null
  createdAt: string
  signCount: number
}

export interface PasskeyRegisterResult {
  passkey: PasskeySummary
  session?: IssuedSession
}

const TRANSPORTS = new Set(['usb', 'nfc', 'ble', 'internal', 'hybrid'])

export class PasskeyService {
  private readonly repo: WebAuthnRepository
  private readonly users: IdentityRepository

  constructor(
    private readonly store: AuthvoraStore,
    private readonly config: ResolvedConfig,
    private readonly identity: IdentityService,
  ) {
    this.repo = new WebAuthnRepository(store)
    this.users = new IdentityRepository(store)
  }

  async registerBegin(accessToken: string | undefined, input: Record<string, unknown>): Promise<Record<string, unknown>> {
    this.#assertReady()
    const now = this.config.now()
    const iso = now.toISOString()
    const challenge = randomBytes(32).toString('base64url')
    let userId: string
    let email: string
    let display: string
    let resident: 'required' | 'preferred' = 'preferred'
    let storedEmail: string | null = null
    let accepted = false
    let profileJson: string | null = null
    if (accessToken) {
      const verified = await this.identity.verifyAccess(accessToken)
      userId = verified.user.id
      email = verified.user.email
      display = displayName(verified.user.email, verified.user.firstName, verified.user.lastName)
    } else {
      this.#assertSignup()
      email = normalizeEmail(input.email) ?? ''
      if (!email) throw new AuthvoraError('INVALID_INPUT', 'Email is invalid.')
      accepted = input.acceptedTermsAndPrivacy === true
      if (this.config.requireAcceptedTerms && !accepted) {
        throw new AuthvoraError('LEGAL_ACCEPTANCE_REQUIRED', 'Terms and privacy acceptance is required.')
      }
      const existing = await this.users.findUserByEmail(email)
      if (existing) throw new AuthvoraError('EMAIL_IN_USE', 'An account with that email already exists.')
      const profile = profileFields(input)
      userId = randomUUID()
      storedEmail = email
      profileJson = JSON.stringify(profile)
      display = displayName(email, profile.firstName, profile.lastName)
      resident = 'required'
    }
    const existing = accessToken ? await this.repo.listForUser(userId) : []
    try {
      await this.repo.insertChallenge({
        id: randomUUID(),
        challengeHash: hashToken(challenge),
        type: 'registration',
        userId,
        email: storedEmail,
        stepUp: false,
        acceptedTerms: accepted,
        profileJson,
        expiresAt: new Date(now.getTime() + CHALLENGE_TTL_MS).toISOString(),
        createdAt: iso,
      })
    } catch (error) {
      rethrow(error)
    }
    const { rpId } = this.#party()
    return {
      challenge,
      rp: { name: 'AuthVora', id: rpId },
      user: { id: Buffer.from(userId, 'utf8').toString('base64url'), name: email, displayName: display },
      pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
      timeout: WEBAUTHN_TIMEOUT_MS,
      attestation: 'none',
      authenticatorSelection: { residentKey: resident, userVerification: 'preferred' },
      excludeCredentials: existing.map((row) => ({ type: 'public-key', id: row.credentialId })),
    }
  }

  async registerFinish(accessToken: string | undefined, body: unknown, context: RequestContext = {}): Promise<PasskeyRegisterResult> {
    this.#assertReady()
    const submitted = readCredential(body, 'webauthn.create')
    const now = this.config.now()
    const iso = now.toISOString()
    const clientData = parseClientData(submitted.clientDataJSON)
    const authDataBytes = parseNoneAttestation(submitted.attestationObject ?? webauthnInvalid())
    const authData = parseAuthData(authDataBytes)
    const party = this.#party()
    assertCeremony({
      clientData,
      authData,
      expectedType: 'webauthn.create',
      challenge: clientData.challenge,
      origin: party.origin,
      rpId: party.rpId,
    })
    if (!authData.credentialId || !authData.coseKey) webauthnInvalid()
    publicKeyFromCose(authData.coseKey)
    const credentialId = authData.credentialId.toString('base64url')
    if (submitted.id !== credentialId) webauthnInvalid()
    let summary: PasskeySummary | undefined
    let created: AuthvoraUser | undefined
    const events: AuthvoraEvent[] = []
    const effects: TenantEffect[] = []
    try {
      await this.repo.transaction(async () => {
        const challenge = await this.repo.consumeChallenge(hashToken(clientData.challenge), 'registration', iso)
        if (!challenge?.userId) webauthnInvalid()
        let user = await this.users.findUserById(challenge.userId)
        if (challenge.email) {
          if (user) webauthnInvalid()
          const profile = readProfile(challenge.profileJson)
          const draft = newUser(challenge.userId, challenge.email, profile, challenge.acceptedTerms ? iso : null, iso)
          const verification = this.#verification(draft, now, iso)
          user = { ...draft, emailVerifiedAt: verification.emailVerifiedAt }
          await this.users.insertUser({
            id: user.id,
            email: user.email,
            firstName: user.firstName,
            lastName: user.lastName,
            preferredLanguage: user.preferredLanguage,
            termsAcceptedAt: user.termsAcceptedAt,
            emailVerifiedAt: user.emailVerifiedAt,
            verificationTokenHash: verification.tokenHash,
            verificationExpiresAt: verification.expiresAt,
            verificationSentAt: verification.sentAt,
            createdAt: iso,
          })
          const createdEvent = this.#event('user.created', user.id, iso, { email: user.email })
          await this.users.audit(createdEvent, context)
          events.push(createdEvent)
          events.push(...(await this.identity.provisionPersonalTenant(user, context, effects)))
          created = user
          if (verification.mail) await deliverMail(this.config, verification.mail)
        } else {
          if (!accessToken) throw new AuthvoraError('SESSION_EXPIRED', 'Session expired.')
          const verified = await this.identity.verifyAccess(accessToken)
          if (!user || verified.user.id !== user.id || verified.user.id !== challenge.userId) webauthnInvalid()
        }
        if (!user || !accountActive(user)) throw new AuthvoraError('ACCOUNT_DISABLED', 'This account cannot sign in.')
        const rowId = randomUUID()
        await this.repo.insertCredential({
          id: rowId,
          userId: user.id,
          credentialId,
          publicKey: authData.coseKey!.toString('base64url'),
          signCount: authData.signCount,
          transports: transportsOf(submitted.transports),
          aaguid: aaguidText(authData.aaguid),
          nickname: nicknameOf(recordField(body, 'nickname')),
          createdAt: iso,
        })
        const registered = this.#event('passkey.registered', user.id, iso)
        await this.users.audit(registered, context)
        events.push(registered)
        const stored = await this.repo.findOwned(rowId, user.id)
        if (!stored) webauthnInvalid()
        summary = toSummary(stored)
      })
    } catch (error) {
      rethrow(error)
    }
    if (!summary) webauthnInvalid()
    if (!created) {
      await this.#flush(events)
      return { passkey: summary }
    }
    try {
      const session = await this.identity.finishPrimaryAuth(created, ['passkey'], context, { events, created })
      return { passkey: summary, session }
    } finally {
      await this.identity.runTenantEffects(effects)
    }
  }

  async authenticateBegin(accessToken: string | undefined, input: Record<string, unknown>): Promise<Record<string, unknown>> {
    this.#assertReady()
    const now = this.config.now()
    const iso = now.toISOString()
    const challenge = randomBytes(32).toString('base64url')
    let userId: string | null = null
    let stepUp = false
    let allow: Array<{ type: 'public-key'; id: string }> = []
    if (accessToken) {
      const verified = await this.identity.verifyAccess(accessToken)
      stepUp = true
      userId = verified.user.id
      const rows = await this.repo.listForUser(verified.user.id)
      allow = rows.map((row) => ({ type: 'public-key', id: row.credentialId }))
    } else if (input.email !== undefined && input.email !== null && input.email !== '') {
      const email = normalizeEmail(input.email)
      const user = email ? await this.users.findUserByEmail(email) : undefined
      const rows = user ? await this.repo.listForUser(user.id) : []
      if (user && rows.length > 0) {
        userId = user.id
        allow = rows.map((row) => ({ type: 'public-key', id: row.credentialId }))
      } else {
        userId = randomUUID()
        allow = [{ type: 'public-key', id: randomBytes(16).toString('base64url') }]
      }
    }
    try {
      await this.repo.insertChallenge({
        id: randomUUID(),
        challengeHash: hashToken(challenge),
        type: 'authentication',
        userId,
        email: null,
        stepUp,
        acceptedTerms: false,
        profileJson: null,
        expiresAt: new Date(now.getTime() + CHALLENGE_TTL_MS).toISOString(),
        createdAt: iso,
      })
    } catch (error) {
      rethrow(error)
    }
    const options: Record<string, unknown> = {
      challenge,
      timeout: WEBAUTHN_TIMEOUT_MS,
      rpId: this.#party().rpId,
      userVerification: 'preferred',
    }
    if (allow.length > 0) options.allowCredentials = allow
    return options
  }

  async authenticateFinish(accessToken: string | undefined, body: unknown, context: RequestContext = {}): Promise<IssuedSession | { ok: true }> {
    this.#assertReady()
    const submitted = readCredential(body, 'webauthn.get')
    const now = this.config.now()
    const iso = now.toISOString()
    const clientData = parseClientData(submitted.clientDataJSON)
    if (!submitted.authenticatorData || !submitted.signature) webauthnInvalid()
    const authData = parseAuthData(submitted.authenticatorData)
    const party = this.#party()
    assertCeremony({
      clientData,
      authData,
      expectedType: 'webauthn.get',
      challenge: clientData.challenge,
      origin: party.origin,
      rpId: party.rpId,
    })
    const credential = await this.repo.findByCredentialId(submitted.id)
    if (!credential) webauthnInvalid()
    const publicKey = publicKeyFromCose(bytesFromBase64Url(credential.publicKey))
    if (!verifyWebAuthnSignature(publicKey, submitted.authenticatorData, submitted.clientDataJSON, submitted.signature)) webauthnInvalid()
    if (submitted.userHandle) {
      const handle = bytesFromBase64Url(submitted.userHandle).toString('utf8')
      if (handle !== credential.userId) webauthnInvalid()
    }
    if (!counterAccepts(credential.signCount, authData.signCount)) webauthnInvalid()
    let stepUp = false
    let user: AuthvoraUser | undefined
    const events: AuthvoraEvent[] = []
    try {
      await this.repo.transaction(async () => {
        const challenge = await this.repo.consumeChallenge(hashToken(clientData.challenge), 'authentication', iso)
        if (!challenge) webauthnInvalid()
        if (challenge.userId && challenge.userId !== credential.userId) webauthnInvalid()
        stepUp = challenge.stepUp
        if (stepUp) {
          if (!accessToken) throw new AuthvoraError('SESSION_EXPIRED', 'Session expired.')
          const verified = await this.identity.verifyAccess(accessToken)
          if (verified.user.id !== credential.userId) webauthnInvalid()
        }
        const found = await this.users.findUserById(credential.userId)
        if (!found || !accountActive(found)) throw new AuthvoraError('ACCOUNT_DISABLED', 'This account cannot sign in.')
        user = found
        if (authData.signCount > credential.signCount) await this.repo.updateSignCount(credential.id, authData.signCount, iso)
        const authenticated = this.#event('passkey.authenticated', found.id, iso, stepUp ? { reason: 'step_up' } : {})
        await this.users.audit(authenticated, context)
        events.push(authenticated)
      })
    } catch (error) {
      rethrow(error)
    }
    if (!user) webauthnInvalid()
    if (stepUp) {
      await this.#flush(events)
      return { ok: true }
    }
    return this.identity.finishPrimaryAuth(user, ['passkey'], context, { events })
  }

  async list(accessToken: string): Promise<{ passkeys: PasskeySummary[] }> {
    this.#assertFeature()
    const verified = await this.identity.verifyAccess(accessToken)
    const rows = await this.repo.listForUser(verified.user.id)
    return { passkeys: rows.map(toSummary) }
  }

  async remove(accessToken: string, id: string, context: RequestContext = {}): Promise<{ ok: true }> {
    this.#assertFeature()
    if (!/^[A-Za-z0-9-]{1,128}$/.test(id)) throw new AuthvoraError('NOT_FOUND', 'Passkey was not found.')
    const verified = await this.identity.verifyAccess(accessToken)
    const iso = this.config.now().toISOString()
    const events: AuthvoraEvent[] = []
    try {
      await this.repo.transaction(async () => {
        const owned = await this.repo.findOwned(id, verified.user.id)
        if (!owned) throw new AuthvoraError('NOT_FOUND', 'Passkey was not found.')
        const remaining = await primaryFactorCount(this.store, this.config, verified.user.id, { passkeyId: id })
        if (remaining < 1) throw new AuthvoraError('CANNOT_UNLINK_LAST_FACTOR', 'Cannot remove the last sign-in method.')
        const deleted = await this.repo.deleteOwned(id, verified.user.id)
        if (!deleted) throw new AuthvoraError('NOT_FOUND', 'Passkey was not found.')
        const removed = this.#event('passkey.removed', verified.user.id, iso)
        await this.users.audit(removed, context)
        events.push(removed)
      })
    } catch (error) {
      rethrow(error)
    }
    await this.#flush(events)
    return { ok: true }
  }

  #assertFeature(): void {
    if (!this.config.features.includes('passkeys')) throw new AuthvoraError('FEATURE_DISABLED', 'Feature passkeys is not enabled.')
  }

  #assertReady(): void {
    this.#assertFeature()
    if (!this.config.loginMethods.includes('passkey') || !this.config.webauthn.rpId || !this.config.webauthn.origin) {
      throw new AuthvoraError('LOGIN_METHOD_DISABLED', 'Login method passkey is not enabled.')
    }
  }

  #assertSignup(): void {
    if (this.config.signupMode === 'inviteOnly') throw new AuthvoraError('SIGNUP_INVITE_ONLY', 'Signup requires an invite.')
  }

  #party(): { rpId: string; origin: string } {
    const rpId = this.config.webauthn.rpId
    const origin = this.config.webauthn.origin
    if (!rpId || !origin) throw new AuthvoraError('LOGIN_METHOD_DISABLED', 'Login method passkey is not enabled.')
    return { rpId, origin }
  }

  #verification(user: AuthvoraUser, now: Date, iso: string): {
    emailVerifiedAt: string | null
    tokenHash: string | null
    expiresAt: string | null
    sentAt: string | null
    mail?: AuthvoraMail
  } {
    if (!this.config.features.includes('email-verification')) {
      return { emailVerifiedAt: null, tokenHash: null, expiresAt: null, sentAt: null }
    }
    if (this.config.skipEmailVerification) return { emailVerifiedAt: iso, tokenHash: null, expiresAt: null, sentAt: null }
    const token = randomBytes(32).toString('base64url')
    const expiresAt = new Date(now.getTime() + this.config.emailVerification.tokenTtlHours * 3_600_000).toISOString()
    return {
      emailVerifiedAt: null,
      tokenHash: hashToken(token),
      expiresAt,
      sentAt: iso,
      mail: {
        type: 'email_verification',
        to: user.email,
        locale: user.preferredLanguage,
        data: { firstName: user.firstName, lastName: user.lastName, token, expiresAt },
      },
    }
  }

  #event(event: AuthvoraEvent['event'], userId: string, timestamp: string, extra: Partial<AuthvoraEvent> = {}): AuthvoraEvent {
    return { schemaVersion: 1, eventId: randomUUID(), event, timestamp, userId, ...extra }
  }

  async #flush(events: AuthvoraEvent[]): Promise<void> {
    if (!this.config.hooks.onEvent) return
    for (const event of events) await this.config.hooks.onEvent(event)
  }
}

function toSummary(row: CredentialRecord): PasskeySummary {
  return {
    id: row.id,
    credentialId: row.credentialId,
    nickname: row.nickname,
    transports: row.transports ? row.transports.split(',').filter((item) => item.length > 0) : [],
    aaguid: row.aaguid,
    createdAt: row.createdAt,
    signCount: row.signCount,
  }
}

interface SubmittedCredential {
  id: string
  clientDataJSON: Buffer
  attestationObject?: Buffer
  authenticatorData?: Buffer
  signature?: Buffer
  userHandle?: string
  transports?: unknown
}

function readCredential(body: unknown, expectedType: 'webauthn.create' | 'webauthn.get'): SubmittedCredential {
  const source = asRecord(body)
  const credential = asRecord(typeof source.id === 'string' || typeof source.rawId === 'string' ? source : source.credential ?? source)
  const response = asRecord(credential.response)
  const id = typeof credential.id === 'string' ? credential.id : typeof credential.rawId === 'string' ? credential.rawId : ''
  if (credential.type !== undefined && credential.type !== 'public-key') webauthnInvalid()
  if (!id) webauthnInvalid()
  const clientDataJSON = typeof response.clientDataJSON === 'string' ? bytesFromBase64Url(response.clientDataJSON) : webauthnInvalid()
  const submitted: SubmittedCredential = { id, clientDataJSON, transports: response.transports }
  if (expectedType === 'webauthn.create') {
    if (typeof response.attestationObject !== 'string') webauthnInvalid()
    submitted.attestationObject = bytesFromBase64Url(response.attestationObject)
  } else {
    if (typeof response.authenticatorData !== 'string' || typeof response.signature !== 'string') webauthnInvalid()
    submitted.authenticatorData = bytesFromBase64Url(response.authenticatorData)
    submitted.signature = bytesFromBase64Url(response.signature)
    if (typeof response.userHandle === 'string' && response.userHandle.length > 0) submitted.userHandle = response.userHandle
  }
  return submitted
}

function transportsOf(value: unknown): string | null {
  if (!Array.isArray(value)) return null
  const picked = value.filter((item): item is string => typeof item === 'string' && TRANSPORTS.has(item))
  return picked.length > 0 ? picked.join(',') : null
}

function nicknameOf(value: unknown): string | null {
  if (value === undefined || value === null || value === '') return null
  if (typeof value !== 'string') throw new AuthvoraError('INVALID_INPUT', 'nickname must be a string or null.')
  const trimmed = value.trim()
  if (trimmed.length > 80) throw new AuthvoraError('INVALID_INPUT', 'nickname is too long.')
  return trimmed || null
}

function recordField(body: unknown, name: string): unknown {
  if (!body || typeof body !== 'object' || Array.isArray(body)) return undefined
  return (body as Record<string, unknown>)[name]
}

function asRecord(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return {}
  return value as Record<string, unknown>
}

function normalizeEmail(value: unknown): string | null {
  if (typeof value !== 'string') return null
  const email = value.trim().toLowerCase()
  if (email.length < 3 || email.length > 320 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return null
  return email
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

function profileFields(input: Record<string, unknown>): { firstName: string | null; lastName: string | null; preferredLanguage: string | null } {
  return {
    firstName: optionalName(input.firstName, 'firstName'),
    lastName: optionalName(input.lastName, 'lastName'),
    preferredLanguage: optionalLanguage(input.preferredLanguage),
  }
}

function readProfile(json: string | null): { firstName: string | null; lastName: string | null; preferredLanguage: string | null } {
  if (!json) return { firstName: null, lastName: null, preferredLanguage: null }
  try {
    const parsed = JSON.parse(json) as Record<string, unknown>
    return profileFields(parsed)
  } catch {
    return { firstName: null, lastName: null, preferredLanguage: null }
  }
}

function displayName(email: string, firstName: string | null, lastName: string | null): string {
  const name = [firstName, lastName].filter((part) => part && part.length > 0).join(' ')
  return name || email
}

function newUser(id: string, email: string, profile: { firstName: string | null; lastName: string | null; preferredLanguage: string | null }, termsAcceptedAt: string | null, iso: string): AuthvoraUser {
  return {
    id,
    email,
    firstName: profile.firstName,
    lastName: profile.lastName,
    preferredLanguage: profile.preferredLanguage,
    termsAcceptedAt,
    emailVerifiedAt: null,
    disabled: false,
    deletedAt: null,
    blacklisted: false,
    isAdmin: false,
    createdAt: iso,
    updatedAt: iso,
  }
}

function accountActive(user: AuthvoraUser): boolean {
  return !user.disabled && !user.blacklisted && user.deletedAt === null
}

function rethrow(error: unknown): never {
  if (isAuthvoraError(error)) throw error
  const message = error instanceof Error ? error.message : String(error)
  if (/unique|duplicate/i.test(message) && /credential_id/i.test(message)) {
    throw new AuthvoraError('WEBAUTHN_INVALID', 'Passkey ceremony is invalid.')
  }
  if (/unique|duplicate/i.test(message) && /email/i.test(message)) {
    throw new AuthvoraError('EMAIL_IN_USE', 'An account with that email already exists.')
  }
  if (/no such table|does not exist|doesn't exist/i.test(message) && /authvora_/i.test(message)) {
    throw new AuthvoraError('MIGRATIONS_PENDING', 'Run migrate before using identity methods.')
  }
  throw sanitizeDbError(error)
}
