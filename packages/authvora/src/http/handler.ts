import { AuthvoraError, isAuthvoraError } from '../errors.js'
import type { FeatureId } from '../features/registry.js'
import { readCookie, serializeCookie, type CookieAttributes } from '../identity/cookies.js'
import type { IssuedSession, RequestContext, UpdateProfileInput } from '../identity/types.js'
import { isOAuthProviderId, type OAuthCallbackResult } from '../oauth/types.js'
import { Authvora, type SessionTransport } from '../server/authvora.js'

export interface AuthvoraHandlerOptions {
  authvora: Authvora
  basePath?: string
  csrf?: { enabled?: boolean }
  /** Forces the Secure cookie flag. Omit to follow cookie config and the request URL. */
  secure?: boolean
  /**
   * When true, the client IP is the first X-Forwarded-For entry.
   * Leave this false unless a trusted proxy overwrites that header.
   */
  trustProxy?: boolean
}

const ROUTES: Record<string, string> = {
  '/v1/signup': 'POST',
  '/v1/login': 'POST',
  '/v1/logout': 'POST',
  '/v1/refresh': 'POST',
  '/v1/verify': 'POST',
  '/v1/me': 'PATCH',
  '/v1/email/confirm': 'POST',
  '/v1/email/resend': 'POST',
  '/v1/email/change': 'POST',
  '/v1/email/change/confirm': 'POST',
  '/v1/password/request-reset': 'POST',
  '/v1/password/reset': 'POST',
}

export function createAuthvoraHandler(options?: AuthvoraHandlerOptions): (request: Request) => Promise<Response> {
  if (!options?.authvora || !(options.authvora instanceof Authvora)) {
    throw new AuthvoraError('INVALID_CONFIG', 'createAuthvoraHandler requires an AuthVora instance.')
  }
  const authvora = options.authvora
  const base = (options.basePath ?? '').replace(/\/$/, '')
  return async (request) => {
    try {
      const url = new URL(request.url)
      const path = stripBase(url.pathname, base)
      const body = await readBody(request, path)
      return await route(options, authvora, request, path, body, base)
    } catch (error) {
      const location = redirectLocation(error)
      if (location) return redirect(location)
      return errorResponse(error)
    }
  }
}

async function route(
  options: AuthvoraHandlerOptions,
  authvora: Authvora,
  request: Request,
  path: string,
  body: unknown,
  base: string,
): Promise<Response> {
  if (path === '/v1/health') return healthHttp(authvora, request)
  if (path === '/v1/jwks') {
    if (request.method.toUpperCase() !== 'GET') return json({ code: 'METHOD_NOT_ALLOWED', message: 'Method not allowed.' }, 405)
    return json(authvora.jwks(), 200)
  }
  if (path === '/.well-known/oauth-authorization-server' || path.startsWith('/mcp/oauth/')) {
    return mcpHttp(authvora, request, path, body, base)
  }
  if (path === '/v1/login-methods' || path.startsWith('/v1/oauth/')) {
    return oauthHttp(options, authvora, request, path, body)
  }
  if (path.startsWith('/v1/passkeys') || path.startsWith('/v1/mfa/') || path.startsWith('/v1/login/email-otp')) {
    return factorHttp(options, authvora, request, path, body)
  }
  if (path.startsWith('/v1/tenants') || path.startsWith('/v1/invites')) {
    return tenantHttp(options, authvora, request, path, body)
  }
  if (path === '/v1/sessions' || path.startsWith('/v1/sessions/')) {
    return sessionHttp(options, authvora, request, path, body)
  }
  if (path === '/v1/me/export') {
    return exportHttp(authvora, request, body)
  }
  if (path === '/v1/admin/users' || path.startsWith('/v1/admin/users/')) {
    return adminHttp(authvora, request, path)
  }
  if (path === '/v1/webhooks/deliver' || path === '/v1/webhooks/endpoints' || path.startsWith('/v1/webhooks/endpoints/')) {
    return webhookHttp(options, authvora, request, path, body)
  }
  const expected = ROUTES[path]
  if (!expected) return json({ code: 'NOT_FOUND', message: 'Not found.' }, 404)
  if (request.method.toUpperCase() !== expected) return json({ code: 'METHOD_NOT_ALLOWED', message: 'Method not allowed.' }, 405)
  const transport = authvora.transport()
  assertCsrf(request, options, transport)
  const context = requestContext(request, options, body)
  if (path === '/v1/signup') {
    const data = record(body)
    const session = await authvora.users.signup(
      {
        email: data.email as string,
        password: data.password as string,
        firstName: data.firstName as string | null | undefined,
        lastName: data.lastName as string | null | undefined,
        preferredLanguage: data.preferredLanguage as string | null | undefined,
        acceptedTermsAndPrivacy: data.acceptedTermsAndPrivacy === true,
        inviteToken: typeof data.inviteToken === 'string' ? data.inviteToken : undefined,
      },
      context,
    )
    const shaped = presentSession(session, request, options, transport)
    return json(shaped.body, 201, shaped.cookies)
  }
  if (path === '/v1/login') {
    const data = record(body)
    const session = await authvora.users.login({ email: data.email as string, password: data.password as string }, context)
    const shaped = presentSession(session, request, options, transport)
    return json(shaped.body, 200, shaped.cookies)
  }
  if (path === '/v1/refresh') {
    const token = refreshToken(request, body, transport)
    if (!token) throw new AuthvoraError('SESSION_EXPIRED', 'Session expired.')
    const session = await authvora.sessions.refresh(token, context)
    const shaped = presentSession(session, request, options, transport)
    return json(shaped.body, 200, shaped.cookies)
  }
  if (path === '/v1/logout') {
    const access = accessToken(request, body, transport)
    const refresh = refreshToken(request, body, transport)
    if (access) await authvora.sessions.logout(access, context)
    if (refresh && refresh !== access) await authvora.sessions.logout(refresh, context)
    return json({ ok: true }, 200, clearCookies(request, options, transport))
  }
  if (path === '/v1/verify') {
    const token = accessToken(request, body, transport)
    if (!token) throw new AuthvoraError('SESSION_EXPIRED', 'Session expired.')
    const header = request.headers.get('x-authvora-tenant-id')
    return json(await authvora.sessions.verifyAccess(token, header ? { tenantId: header } : undefined), 200)
  }
  if (path === '/v1/email/confirm') {
    requireFeature(authvora, 'email-verification')
    const session = await authvora.email.confirm(field(body, 'token'), context)
    const shaped = presentSession(session, request, options, transport)
    return json(shaped.body, 200, shaped.cookies)
  }
  if (path === '/v1/email/resend') {
    requireFeature(authvora, 'email-verification')
    const token = accessToken(request, body, transport)
    if (!token) throw new AuthvoraError('SESSION_EXPIRED', 'Session expired.')
    return json(await authvora.email.send(token), 200)
  }
  if (path === '/v1/email/change') {
    requireFeature(authvora, 'email-change')
    const token = accessToken(request, body, transport)
    if (!token) throw new AuthvoraError('SESSION_EXPIRED', 'Session expired.')
    const data = record(body)
    const currentPassword = field(data, 'currentPassword')
    return json(await authvora.email.requestChange(token, {
      email: field(data, 'email'),
      ...(currentPassword ? { currentPassword } : {}),
    }, context), 200)
  }
  if (path === '/v1/email/change/confirm') {
    requireFeature(authvora, 'email-change')
    return json(await authvora.email.confirmChange({ token: field(body, 'token') }, context), 200)
  }
  if (path === '/v1/password/request-reset') {
    requireFeature(authvora, 'password-reset')
    return json(await authvora.password.requestReset(field(body, 'email'), context), 200)
  }
  if (path === '/v1/password/reset') {
    requireFeature(authvora, 'password-reset')
    const data = record(body)
    await authvora.password.reset({ token: field(data, 'token'), password: field(data, 'password') })
    return json({ ok: true }, 200)
  }
  const token = accessToken(request, body, transport)
  if (!token) throw new AuthvoraError('SESSION_EXPIRED', 'Session expired.')
  const verified = await authvora.sessions.verifyAccess(token)
  const user = await authvora.users.updateProfile(verified.user.id, record(body) as UpdateProfileInput)
  return json({ user }, 200)
}

function presentSession(
  session: IssuedSession,
  request: Request,
  options: AuthvoraHandlerOptions,
  transport: SessionTransport,
): { body: Record<string, unknown>; cookies: string[] } {
  const cookies = transport.authMode === 'bearer' ? [] : writeCookies(session, request, options, transport)
  if (transport.authMode !== 'cookie') return { body: { ...session }, cookies }
  const body: Record<string, unknown> = {}
  for (const [key, value] of Object.entries(session)) {
    if (key === 'accessToken' || key === 'refreshToken') continue
    body[key] = value
  }
  return { body, cookies }
}

function writeCookies(session: IssuedSession, request: Request, options: AuthvoraHandlerOptions, transport: SessionTransport): string[] {
  const secure = secureNow(request, options, transport)
  const base = cookieBase(transport, secure)
  return [
    serializeCookie(transport.cookies.accessName, session.accessToken, { ...base, maxAge: transport.accessTtlSeconds }),
    serializeCookie(transport.cookies.refreshName, session.refreshToken, { ...base, maxAge: transport.refreshTtlSeconds }),
  ]
}

function clearCookies(request: Request, options: AuthvoraHandlerOptions, transport: SessionTransport): string[] {
  if (transport.authMode === 'bearer') return []
  const base = cookieBase(transport, secureNow(request, options, transport))
  return [transport.cookies.accessName, transport.cookies.refreshName].map((name) => serializeCookie(name, '', { ...base, maxAge: 0 }))
}

function cookieBase(transport: SessionTransport, secure: boolean): CookieAttributes {
  return {
    maxAge: 0,
    httpOnly: true,
    secure,
    sameSite: transport.cookies.sameSite,
    domain: transport.cookies.domain,
  }
}

function secureNow(request: Request, options: AuthvoraHandlerOptions, transport: SessionTransport): boolean {
  if (transport.cookies.sameSite === 'None') return true
  if (typeof options.secure === 'boolean') return options.secure
  if (typeof transport.cookies.secure === 'boolean') return transport.cookies.secure
  if (new URL(request.url).protocol === 'https:') return true
  return request.headers.get('x-forwarded-proto')?.split(',')[0]?.trim().toLowerCase() === 'https'
}

function requireFeature(authvora: Authvora, id: FeatureId): void {
  if (!authvora.features.selected.includes(id)) throw new AuthvoraError('FEATURE_DISABLED', `Feature ${id} is not enabled.`)
}

function assertCsrf(request: Request, options: AuthvoraHandlerOptions, transport: SessionTransport): void {
  const enabled = typeof options.csrf?.enabled === 'boolean' ? options.csrf.enabled : transport.authMode !== 'bearer'
  if (!enabled) return
  if (transport.authMode === 'both' && bearer(request)) return
  const value = request.headers.get('x-authvora-csrf')
  if (!value || value.trim() === '' || value.length > 200) throw new AuthvoraError('CSRF_FAILED', 'CSRF check failed.')
}

function bearer(request: Request): string {
  const match = /^Bearer\s+(\S+)$/i.exec(request.headers.get('authorization') ?? '')
  return match?.[1] ?? ''
}

function accessToken(request: Request, body: unknown, transport: SessionTransport): string {
  if (transport.authMode !== 'cookie') {
    const fromHeader = bearer(request)
    if (fromHeader) return fromHeader
    const fromBody = field(body, 'accessToken')
    if (fromBody) return fromBody
  }
  if (transport.authMode === 'bearer') return ''
  return readCookie(request.headers.get('cookie'), transport.cookies.accessName) ?? ''
}

function refreshToken(request: Request, body: unknown, transport: SessionTransport): string {
  if (transport.authMode !== 'cookie') {
    const fromBody = field(body, 'refreshToken')
    if (fromBody) return fromBody
  }
  if (transport.authMode === 'bearer') return ''
  return readCookie(request.headers.get('cookie'), transport.cookies.refreshName) ?? ''
}

function field(body: unknown, name: string): string {
  if (!body || typeof body !== 'object' || Array.isArray(body)) return ''
  const value = (body as Record<string, unknown>)[name]
  return typeof value === 'string' ? value : ''
}

function requestContext(request: Request, options: AuthvoraHandlerOptions, body?: unknown): RequestContext {
  return {
    ip: options.trustProxy === true ? clientIp(request.headers.get('x-forwarded-for')) : null,
    userAgent: clip(request.headers.get('user-agent'), 512),
    label: labelOf(request.headers.get('x-authvora-session-label')),
    captchaToken: captchaToken(body),
  }
}

function captchaToken(body: unknown): string | null {
  if (!body || typeof body !== 'object' || Array.isArray(body)) return null
  const value = (body as Record<string, unknown>).captchaToken
  if (typeof value !== 'string') return null
  const token = value.trim()
  if (!token || token.length > 4096) return null
  return token
}

function stripBase(pathname: string, base: string): string {
  if (!base) return pathname
  if (pathname === base) return '/'
  if (pathname.startsWith(`${base}/`)) return pathname.slice(base.length) || '/'
  return pathname
}

function clientIp(raw: string | null): string | null {
  if (!raw) return null
  const first = raw.split(',')[0]?.trim() ?? ''
  if (!/^[A-Za-z0-9:.-]{1,64}$/.test(first)) return null
  return first
}

function clip(value: string | null, max: number): string | null {
  if (!value) return null
  const trimmed = value.trim()
  if (!trimmed) return null
  return trimmed.slice(0, max)
}

function labelOf(value: string | null): string | null {
  if (!value) return null
  let cleaned = ''
  for (const char of value) {
    const code = char.charCodeAt(0)
    if (code < 32 || code === 127) continue
    cleaned += char
  }
  const trimmed = cleaned.trim().slice(0, 80)
  return trimmed || null
}

async function factorHttp(
  options: AuthvoraHandlerOptions,
  authvora: Authvora,
  request: Request,
  path: string,
  body: unknown,
): Promise<Response> {
  const method = request.method.toUpperCase()
  const transport = authvora.transport()
  if (method !== 'GET' && method !== 'HEAD') assertCsrf(request, options, transport)
  const context = requestContext(request, options, body)
  const token = accessToken(request, body, transport)
  if (path === '/v1/passkeys') {
    if (method !== 'GET') return json({ code: 'METHOD_NOT_ALLOWED', message: 'Method not allowed.' }, 405)
    return json(await authvora.passkeys.list(token), 200)
  }
  if (path === '/v1/mfa/totp' && method !== 'DELETE') return json({ code: 'METHOD_NOT_ALLOWED', message: 'Method not allowed.' }, 405)
  const passkeyItem = /^\/v1\/passkeys\/([^/]+)$/.exec(path)
  if (passkeyItem) {
    if (method !== 'DELETE') return json({ code: 'METHOD_NOT_ALLOWED', message: 'Method not allowed.' }, 405)
    return json(await authvora.passkeys.remove(token, decodeURIComponent(passkeyItem[1] ?? ''), context), 200)
  }
  if (path === '/v1/passkeys/register/begin') return postOnly(method, () => authvora.passkeys.registerBegin(token || undefined, record(body)))
  if (path === '/v1/passkeys/register/finish') {
    return postOnly(method, async () => {
      const result = await authvora.passkeys.registerFinish(token || undefined, body, context)
      return sessionEnvelope(result.session, { passkey: result.passkey }, request, options, transport)
    })
  }
  if (path === '/v1/passkeys/authenticate/begin') {
    return postOnly(method, () => authvora.passkeys.authenticateBegin(token || undefined, record(body)))
  }
  if (path === '/v1/passkeys/authenticate/finish') {
    return postOnly(method, async () => {
      const result = await authvora.passkeys.authenticateFinish(token || undefined, body, context)
      if ('accessToken' in result) return sessionEnvelope(result, {}, request, options, transport)
      return { status: 200, body: result, cookies: [] }
    })
  }
  if (path === '/v1/mfa/totp/enroll/begin') {
    return postOnly(method, () => authvora.totp.enrollBegin({ accessToken: token || undefined, mfaToken: field(body, 'mfaToken') || undefined }))
  }
  if (path === '/v1/mfa/totp/enroll/confirm') {
    return postOnly(method, async () => {
      const result = await authvora.totp.enrollConfirm(
        { accessToken: token || undefined, mfaToken: field(body, 'mfaToken') || undefined, code: field(body, 'code') },
        context,
      )
      return sessionEnvelope(result.session, { recoveryCodes: result.recoveryCodes }, request, options, transport)
    })
  }
  if (path === '/v1/mfa/totp/verify') {
    return postOnly(method, async () => {
      const session = await authvora.totp.verify(
        { mfaToken: field(body, 'mfaToken'), code: field(body, 'code') || undefined, recoveryCode: field(body, 'recoveryCode') || undefined },
        context,
      )
      return sessionEnvelope(session, {}, request, options, transport)
    })
  }
  if (path === '/v1/mfa/totp/recovery-codes') {
    return postOnly(method, () =>
      authvora.totp.regenerate({
        accessToken: token || undefined,
        password: field(body, 'password') || undefined,
        code: field(body, 'code') || undefined,
        recoveryCode: field(body, 'recoveryCode') || undefined,
      }),
    )
  }
  if (path === '/v1/mfa/totp' && method === 'DELETE') {
    return json(
      await authvora.totp.disable(
        {
          accessToken: token || undefined,
          password: field(body, 'password') || undefined,
          code: field(body, 'code') || undefined,
          recoveryCode: field(body, 'recoveryCode') || undefined,
        },
        context,
      ),
      200,
    )
  }
  if (path === '/v1/login/email-otp/request') {
    return postOnly(method, () => authvora.emailOtp.request(field(body, 'email'), context))
  }
  if (path === '/v1/login/email-otp/verify') {
    return postOnly(method, async () => {
      const data = record(body)
      const session = await authvora.emailOtp.verify(
        { email: data.email as string, code: data.code as string, acceptedTermsAndPrivacy: data.acceptedTermsAndPrivacy === true },
        context,
      )
      return sessionEnvelope(session, {}, request, options, transport)
    })
  }
  if (method !== 'GET' && method !== 'POST' && method !== 'DELETE') return json({ code: 'METHOD_NOT_ALLOWED', message: 'Method not allowed.' }, 405)
  return json({ code: 'NOT_FOUND', message: 'Not found.' }, 404)
}

async function postOnly(method: string, run: () => Promise<Record<string, unknown> | FactorResult>): Promise<Response> {
  if (method !== 'POST') return json({ code: 'METHOD_NOT_ALLOWED', message: 'Method not allowed.' }, 405)
  const result = await run()
  if (isFactorResult(result)) return json(result.body, result.status, result.cookies)
  return json(result, 200)
}

interface FactorResult {
  status: number
  body: Record<string, unknown>
  cookies: string[]
}

function isFactorResult(value: Record<string, unknown> | FactorResult): value is FactorResult {
  return 'cookies' in value && 'status' in value && 'body' in value
}

function sessionEnvelope(
  session: IssuedSession | undefined,
  extra: Record<string, unknown>,
  request: Request,
  options: AuthvoraHandlerOptions,
  transport: SessionTransport,
): FactorResult {
  if (!session) return { status: 200, body: extra, cookies: [] }
  const shaped = presentSession(session, request, options, transport)
  return { status: 200, body: { ...shaped.body, ...extra }, cookies: shaped.cookies }
}

async function tenantHttp(
  options: AuthvoraHandlerOptions,
  authvora: Authvora,
  request: Request,
  path: string,
  body: unknown,
): Promise<Response> {
  requireFeature(authvora, 'tenancy')
  const method = request.method.toUpperCase()
  const transport = authvora.transport()
  if (method !== 'GET' && method !== 'HEAD') assertCsrf(request, options, transport)
  const context = requestContext(request, options, body)
  const token = accessToken(request, body, transport)
  if (!token) throw new AuthvoraError('SESSION_EXPIRED', 'Session expired.')
  if (path === '/v1/tenants') {
    if (method === 'GET') return json(await authvora.tenants.list(token), 200)
    if (method === 'POST') return json(await authvora.tenants.create(token, record(body), context), 201)
    return json({ code: 'METHOD_NOT_ALLOWED', message: 'Method not allowed.' }, 405)
  }
  const accept = /^\/v1\/invites\/([^/]+)\/accept$/.exec(path)
  if (accept) {
    if (method !== 'POST') return json({ code: 'METHOD_NOT_ALLOWED', message: 'Method not allowed.' }, 405)
    return json(await authvora.tenants.acceptInvite(token, decodePart(accept[1] ?? ''), context), 200)
  }
  if (path.startsWith('/v1/invites')) return json({ code: 'NOT_FOUND', message: 'Not found.' }, 404)
  const transfer = /^\/v1\/tenants\/([^/]+)\/transfer-founder$/.exec(path)
  if (transfer) {
    if (method !== 'POST') return json({ code: 'METHOD_NOT_ALLOWED', message: 'Method not allowed.' }, 405)
    return json(await authvora.tenants.transferFounder(token, decodePart(transfer[1] ?? ''), record(body), context), 200)
  }
  const member = /^\/v1\/tenants\/([^/]+)\/members(?:\/([^/]+))?$/.exec(path)
  if (member) {
    const tenantId = decodePart(member[1] ?? '')
    const userId = member[2] ? decodePart(member[2]) : ''
    if (!userId) {
      if (method !== 'GET') return json({ code: 'METHOD_NOT_ALLOWED', message: 'Method not allowed.' }, 405)
      return json(await authvora.tenants.members(token, tenantId), 200)
    }
    if (method === 'PATCH') return json(await authvora.tenants.setRole(token, tenantId, userId, record(body).role, context), 200)
    if (method === 'DELETE') return json(await authvora.tenants.removeMember(token, tenantId, userId, context), 200)
    return json({ code: 'METHOD_NOT_ALLOWED', message: 'Method not allowed.' }, 405)
  }
  const inviteAction = /^\/v1\/tenants\/([^/]+)\/invites\/([^/]+)\/(resend|revoke)$/.exec(path)
  if (inviteAction) {
    if (method !== 'POST') return json({ code: 'METHOD_NOT_ALLOWED', message: 'Method not allowed.' }, 405)
    const tenantId = decodePart(inviteAction[1] ?? '')
    const inviteId = decodePart(inviteAction[2] ?? '')
    if (inviteAction[3] === 'resend') return json(await authvora.tenants.resendInvite(token, tenantId, inviteId, context), 200)
    return json(await authvora.tenants.revokeInvite(token, tenantId, inviteId, context), 200)
  }
  const invites = /^\/v1\/tenants\/([^/]+)\/invites$/.exec(path)
  if (invites) {
    if (method !== 'POST') return json({ code: 'METHOD_NOT_ALLOWED', message: 'Method not allowed.' }, 405)
    return json(await authvora.tenants.invite(token, decodePart(invites[1] ?? ''), record(body), context), 201)
  }
  const apiKey = /^\/v1\/tenants\/([^/]+)\/api-keys(\/rotate)?$/.exec(path)
  if (apiKey) {
    requireFeature(authvora, 'tenant-api-keys')
    const tenantId = decodePart(apiKey[1] ?? '')
    if (apiKey[2] === '/rotate') {
      if (method !== 'POST') return json({ code: 'METHOD_NOT_ALLOWED', message: 'Method not allowed.' }, 405)
      return json(await authvora.apiKeys.rotate(token, tenantId, context), 200)
    }
    if (method !== 'GET') return json({ code: 'METHOD_NOT_ALLOWED', message: 'Method not allowed.' }, 405)
    return json(await authvora.apiKeys.getMeta(token, tenantId), 200)
  }
  const tenant = /^\/v1\/tenants\/([^/]+)$/.exec(path)
  if (tenant) {
    const tenantId = decodePart(tenant[1] ?? '')
    if (method === 'GET') return json(await authvora.tenants.get(token, tenantId), 200)
    if (method === 'PATCH') return json(await authvora.tenants.rename(token, tenantId, record(body), context), 200)
    return json({ code: 'METHOD_NOT_ALLOWED', message: 'Method not allowed.' }, 405)
  }
  return json({ code: 'NOT_FOUND', message: 'Not found.' }, 404)
}

async function sessionHttp(
  options: AuthvoraHandlerOptions,
  authvora: Authvora,
  request: Request,
  path: string,
  body: unknown,
): Promise<Response> {
  const method = request.method.toUpperCase()
  const transport = authvora.transport()
  if (method !== 'GET' && method !== 'HEAD') assertCsrf(request, options, transport)
  const context = requestContext(request, options, body)
  const token = accessToken(request, body, transport)
  if (!token) throw new AuthvoraError('SESSION_EXPIRED', 'Session expired.')
  const verified = await authvora.sessions.verifyAccess(token)
  if (path === '/v1/sessions') {
    if (method === 'GET') {
      const sessions = await authvora.sessions.listForUser(verified.user.id)
      return json(
        {
          currentSessionId: verified.sessionId,
          sessions: sessions.map((session) => ({ ...session, current: session.id === verified.sessionId })),
        },
        200,
      )
    }
    if (method === 'DELETE') {
      const all = new URL(request.url).searchParams.get('all')
      const includeCurrent = all === 'true' || all === '1'
      const result = await authvora.sessions.revokeAllForUser(
        verified.user.id,
        includeCurrent ? undefined : { exceptSessionId: verified.sessionId },
        context,
      )
      return json(result, 200)
    }
    return json({ code: 'METHOD_NOT_ALLOWED', message: 'Method not allowed.' }, 405)
  }
  const match = /^\/v1\/sessions\/([^/]+)$/.exec(path)
  if (!match) return json({ code: 'NOT_FOUND', message: 'Not found.' }, 404)
  if (method !== 'DELETE') return json({ code: 'METHOD_NOT_ALLOWED', message: 'Method not allowed.' }, 405)
  return json(await authvora.sessions.revokeForUser(verified.user.id, decodePart(match[1] ?? ''), context), 200)
}

async function exportHttp(authvora: Authvora, request: Request, body: unknown): Promise<Response> {
  requireFeature(authvora, 'account-lifecycle')
  const method = request.method.toUpperCase()
  if (method !== 'GET') return json({ code: 'METHOD_NOT_ALLOWED', message: 'Method not allowed.' }, 405)
  const token = accessToken(request, body, authvora.transport())
  if (!token) throw new AuthvoraError('SESSION_EXPIRED', 'Session expired.')
  const verified = await authvora.sessions.verifyAccess(token)
  return json(await authvora.users.exportGdpr(verified.user.id), 200)
}

async function webhookHttp(
  options: AuthvoraHandlerOptions,
  authvora: Authvora,
  request: Request,
  path: string,
  body: unknown,
): Promise<Response> {
  requireFeature(authvora, 'webhooks')
  const method = request.method.toUpperCase()
  const transport = authvora.transport()
  if (method !== 'GET' && method !== 'HEAD') assertCsrf(request, options, transport)
  const token = accessToken(request, body, transport)
  if (!token) throw new AuthvoraError('SESSION_EXPIRED', 'Session expired.')
  const verified = await authvora.sessions.verifyAccess(token)
  if (!verified.user.isAdmin) throw new AuthvoraError('ADMIN_REQUIRED', 'Admin access is required.')
  if (path === '/v1/webhooks/deliver') {
    if (method !== 'POST') return json({ code: 'METHOD_NOT_ALLOWED', message: 'Method not allowed.' }, 405)
    return json(await authvora.webhooks.deliverDue(), 200)
  }
  if (path === '/v1/webhooks/endpoints') {
    if (method === 'GET') return json(await authvora.webhooks.listEndpoints(), 200)
    if (method === 'POST') {
      const data = record(body)
      return json(await authvora.webhooks.upsertEndpoint({ url: data.url, events: data.events, enabled: data.enabled }), 201)
    }
    return json({ code: 'METHOD_NOT_ALLOWED', message: 'Method not allowed.' }, 405)
  }
  const match = /^\/v1\/webhooks\/endpoints\/([^/]+)$/.exec(path)
  if (!match) return json({ code: 'NOT_FOUND', message: 'Not found.' }, 404)
  const id = decodePart(match[1] ?? '')
  if (method === 'PATCH') {
    const data = record(body)
    const patch: { id: string; url?: unknown; events?: unknown; enabled?: unknown } = { id }
    if ('url' in data) patch.url = data.url
    if ('events' in data) patch.events = data.events
    if ('enabled' in data) patch.enabled = data.enabled
    return json(await authvora.webhooks.upsertEndpoint(patch), 200)
  }
  if (method === 'DELETE') return json(await authvora.webhooks.deleteEndpoint(id), 200)
  return json({ code: 'METHOD_NOT_ALLOWED', message: 'Method not allowed.' }, 405)
}

async function adminHttp(authvora: Authvora, request: Request, path: string): Promise<Response> {
  requireFeature(authvora, 'admin-users')
  const method = request.method.toUpperCase()
  if (method !== 'GET') return json({ code: 'METHOD_NOT_ALLOWED', message: 'Method not allowed.' }, 405)
  const token = accessToken(request, undefined, authvora.transport())
  if (!token) throw new AuthvoraError('SESSION_EXPIRED', 'Session expired.')
  if (path === '/v1/admin/users') {
    const query = new URL(request.url).searchParams
    return json(
      await authvora.admin.users.search(token, {
        q: query.get('q') ?? '',
        cursor: query.get('cursor'),
        limit: query.get('limit'),
      }),
      200,
    )
  }
  const match = /^\/v1\/admin\/users\/([^/]+)$/.exec(path)
  if (!match) return json({ code: 'NOT_FOUND', message: 'Not found.' }, 404)
  return json(await authvora.admin.users.get(token, decodePart(match[1] ?? '')), 200)
}

function decodePart(value: string): string {
  try {
    return decodeURIComponent(value)
  } catch {
    return value
  }
}

async function oauthHttp(
  options: AuthvoraHandlerOptions,
  authvora: Authvora,
  request: Request,
  path: string,
  body: unknown,
): Promise<Response> {
  const method = request.method.toUpperCase()
  if (path === '/v1/login-methods') {
    if (method !== 'GET') return json({ code: 'METHOD_NOT_ALLOWED', message: 'Method not allowed.' }, 405)
    return json(authvora.loginMethods.get(), 200)
  }
  const match = /^\/v1\/oauth\/([a-z0-9_-]+)(?:\/([a-z]+))?$/.exec(path)
  if (!match) return json({ code: 'NOT_FOUND', message: 'Not found.' }, 404)
  const provider = match[1] ?? ''
  const action = match[2]
  if (!isOAuthProviderId(provider)) return json({ code: 'NOT_FOUND', message: 'Not found.' }, 404)
  const transport = authvora.transport()
  if (!oauthCsrfExempt(method, action)) assertCsrf(request, options, transport)
  const context = requestContext(request, options, body)
  if (!action) {
    if (method !== 'DELETE') return json({ code: 'METHOD_NOT_ALLOWED', message: 'Method not allowed.' }, 405)
    const token = accessToken(request, body, transport)
    if (!token) throw new AuthvoraError('SESSION_EXPIRED', 'Session expired.')
    return json(await authvora.oauth.unlink(provider, token, context), 200)
  }
  if (action === 'status') {
    if (method !== 'GET') return json({ code: 'METHOD_NOT_ALLOWED', message: 'Method not allowed.' }, 405)
    return json(authvora.oauth.status(provider), 200)
  }
  if (action === 'authorize') {
    if (method !== 'GET') return json({ code: 'METHOD_NOT_ALLOWED', message: 'Method not allowed.' }, 405)
    const query = new URL(request.url).searchParams
    const token = accessToken(request, body, transport)
    const started = await authvora.oauth.authorize(provider, {
      redirectUri: query.get('redirect_uri') ?? undefined,
      returnUrl: query.get('returnUrl') ?? undefined,
      acceptedTermsAndPrivacy: query.get('acceptedTermsAndPrivacy') === 'true',
      linkAccessToken: token || undefined,
      context,
    })
    return redirect(started.authorizationUrl)
  }
  if (action === 'callback') {
    if (method !== 'GET' && method !== 'POST') return json({ code: 'METHOD_NOT_ALLOWED', message: 'Method not allowed.' }, 405)
    const query = new URL(request.url).searchParams
    const data = recordLoose(body)
    const pick = (name: string): string | undefined => {
      const fromBody = data[name]
      if (typeof fromBody === 'string' && fromBody.length > 0) return fromBody
      return query.get(name) ?? undefined
    }
    const result = await authvora.oauth.callback(provider, {
      code: pick('code'),
      state: pick('state'),
      error: pick('error'),
      user: pick('user'),
      redirectUri: pick('redirect_uri'),
      context,
    })
    return callbackResponse(result)
  }
  if (action === 'exchange') {
    if (method !== 'POST') return json({ code: 'METHOD_NOT_ALLOWED', message: 'Method not allowed.' }, 405)
    const session = await authvora.oauth.exchange(provider, field(body, 'code'), context)
    const shaped = presentSession(session, request, options, transport)
    return json(shaped.body, 200, shaped.cookies)
  }
  return json({ code: 'NOT_FOUND', message: 'Not found.' }, 404)
}

function oauthCsrfExempt(method: string, action: string | undefined): boolean {
  if (method === 'GET' || method === 'HEAD') return true
  return method === 'POST' && action === 'callback'
}

function callbackResponse(result: OAuthCallbackResult): Response {
  if (result.type === 'redirect') return redirect(result.location)
  return json(result.body, 200)
}

async function mcpHttp(authvora: Authvora, request: Request, path: string, body: unknown, base: string): Promise<Response> {
  if (!authvora.features.selected.includes('mcp-oauth')) {
    throw new AuthvoraError('FEATURE_DISABLED', 'Feature mcp-oauth is not enabled.')
  }
  const method = request.method.toUpperCase()
  const issuer = mcpIssuer(authvora, request, base)
  if (path === '/.well-known/oauth-authorization-server') {
    if (method !== 'GET' && method !== 'HEAD') return json({ code: 'METHOD_NOT_ALLOWED', message: 'Method not allowed.' }, 405)
    return json(await authvora.mcp.metadata(issuer), 200)
  }
  if (path === '/mcp/oauth/register') {
    if (method !== 'POST') return json({ code: 'METHOD_NOT_ALLOWED', message: 'Method not allowed.' }, 405)
    return json(await authvora.mcp.register(body), 201)
  }
  if (path === '/mcp/oauth/authorize') {
    if (method !== 'GET') return json({ code: 'METHOD_NOT_ALLOWED', message: 'Method not allowed.' }, 405)
    const token = accessToken(request, body, authvora.transport())
    const result = await authvora.mcp.authorize({ issuer, accessToken: token || undefined, query: queryRecord(request) })
    return redirect(result.location)
  }
  if (path === '/mcp/oauth/continue') {
    if (method !== 'GET') return json({ code: 'METHOD_NOT_ALLOWED', message: 'Method not allowed.' }, 405)
    const token = accessToken(request, body, authvora.transport())
    const sessionId = new URL(request.url).searchParams.get('sessionId') ?? ''
    const result = await authvora.mcp.continueAuthorization({ issuer, accessToken: token || undefined, sessionId })
    return redirect(result.location)
  }
  if (path === '/mcp/oauth/token') {
    if (method !== 'POST') return json({ code: 'METHOD_NOT_ALLOWED', message: 'Method not allowed.' }, 405)
    return json(await authvora.mcp.token(recordLoose(body), request.headers.get('authorization') ?? undefined), 200)
  }
  if (path === '/mcp/oauth/revoke') {
    if (method !== 'POST') return json({ code: 'METHOD_NOT_ALLOWED', message: 'Method not allowed.' }, 405)
    return json(await authvora.mcp.revoke(recordLoose(body), request.headers.get('authorization') ?? undefined), 200)
  }
  return json({ code: 'NOT_FOUND', message: 'Not found.' }, 404)
}

function mcpIssuer(authvora: Authvora, request: Request, base: string): string {
  const configured = authvora.redactedConfig().mcpPublicBaseUrl
  if (typeof configured === 'string' && configured.length > 0) return configured
  return `${new URL(request.url).origin}${base}`
}

function queryRecord(request: Request): Record<string, string> {
  const query: Record<string, string> = {}
  for (const [key, value] of new URL(request.url).searchParams) {
    if (query[key] === undefined) query[key] = value
  }
  return query
}

function redirect(location: string): Response {
  return new Response(null, { status: 302, headers: { location, 'cache-control': 'no-store' } })
}

function redirectLocation(error: unknown): string | undefined {
  if (!isAuthvoraError(error)) return undefined
  const location = error.details.redirectLocation
  if (typeof location !== 'string') return undefined
  try {
    const url = new URL(location)
    if ((url.protocol !== 'https:' && url.protocol !== 'http:') || url.username || url.password) return undefined
    return location
  } catch {
    return undefined
  }
}

function recordLoose(body: unknown): Record<string, unknown> {
  if (!body || typeof body !== 'object' || Array.isArray(body)) return {}
  return body as Record<string, unknown>
}

async function readBody(request: Request, path: string): Promise<unknown> {
  if (request.method === 'GET' || request.method === 'HEAD') return undefined
  const text = await request.text()
  if (text.length > 20_000) throw new AuthvoraError('INVALID_INPUT', 'Request body is too large.')
  if (!text.trim()) return {}
  const type = request.headers.get('content-type') ?? ''
  const formPath = /^\/v1\/oauth\/[^/]+\/callback$/.test(path) || path === '/mcp/oauth/token' || path === '/mcp/oauth/revoke' || path === '/mcp/oauth/register'
  if (type.includes('application/x-www-form-urlencoded') && formPath) {
    const params = new URLSearchParams(text)
    const form: Record<string, string> = {}
    for (const [key, value] of params) {
      if (form[key] === undefined) form[key] = value
    }
    return form
  }
  try {
    return JSON.parse(text) as unknown
  } catch {
    throw new AuthvoraError('INVALID_INPUT', 'Request body must be JSON.')
  }
}

function record(body: unknown): Record<string, unknown> {
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    throw new AuthvoraError('INVALID_INPUT', 'Request body must be a JSON object.')
  }
  return body as Record<string, unknown>
}

async function healthHttp(authvora: Authvora, request: Request): Promise<Response> {
  if (request.method.toUpperCase() !== 'GET') {
    return json({ code: 'METHOD_NOT_ALLOWED', message: 'Method not allowed.' }, 405)
  }
  const report = await authvora.doctor()
  return json(
    {
      ok: report.ok,
      checks: report.checks.map((check) => ({
        id: check.id,
        ok: check.ok,
        severity: check.severity,
        code: check.code,
      })),
    },
    report.ok ? 200 : 503,
  )
}

function json(body: unknown, status: number, cookies: string[] = [], extra: Record<string, string> = {}): Response {
  const headers = new Headers({
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
  })
  for (const [key, value] of Object.entries(extra)) headers.set(key, value)
  for (const cookie of cookies) headers.append('set-cookie', cookie)
  return new Response(JSON.stringify(body), { status, headers })
}

function errorResponse(error: unknown): Response {
  if (isAuthvoraError(error)) {
    const message = error.code === 'DATABASE_UNREACHABLE' || error.code === 'MIGRATION_FAILED' ? 'Request failed.' : error.message
    const body: Record<string, unknown> = { code: error.code, message }
    if (error.code === 'PASSWORD_TOO_WEAK' && Array.isArray(error.details.missing)) body.missing = error.details.missing
    if (error.code === 'MFA_REQUIRED') {
      body.mfaToken = error.details.mfaToken
      body.totpRequired = true
      body.enrollmentRequired = error.details.enrollmentRequired === true
    }
    const extra: Record<string, string> = {}
    if (
      (error.code === 'RESEND_COOLDOWN' || error.code === 'ACCOUNT_TEMPORARILY_LOCKED' || error.code === 'RATE_LIMITED') &&
      typeof error.details.retryAfterSeconds === 'number'
    ) {
      body.retryAfterSeconds = error.details.retryAfterSeconds
      extra['retry-after'] = String(error.details.retryAfterSeconds)
    }
    return json(body, error.httpStatus, [], extra)
  }
  return json({ code: 'DATABASE_UNREACHABLE', message: 'Request failed.' }, 500)
}
