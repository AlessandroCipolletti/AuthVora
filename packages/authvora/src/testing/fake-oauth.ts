import { createHash, generateKeyPairSync, randomBytes, sign, type KeyObject } from 'node:crypto'
import type { OAuthAuthorizationBinding, OAuthProviderId, OAuthTransport } from '../oauth/types.js'

export interface FakeOAuthProfile {
  subject: string
  email?: string | null
  emailVerified?: boolean
  name?: string | null
  givenName?: string | null
  familyName?: string | null
  emails?: ReadonlyArray<{ email: string; primary?: boolean; verified?: boolean }>
}

export interface FakeOAuth {
  identify(provider: OAuthProviderId, profile: FakeOAuthProfile): void
  /** The next token for this provider uses `audience` once, then the configured client id again. */
  audience(provider: OAuthProviderId, audience: string): void
  /** The next Google or Apple ID token uses `issuer` once, then the provider default again. */
  issuer(provider: OAuthProviderId, issuer: string): void
  readonly transport: OAuthTransport
}

interface StoredProfile {
  subject: string
  email: string | null
  emailVerified: boolean
  givenName: string | null
  familyName: string | null
  name: string | null
  emails?: FakeOAuthProfile['emails']
}

const ISSUERS: Partial<Record<OAuthProviderId, string>> = {
  google: 'https://accounts.google.com',
  apple: 'https://appleid.apple.com',
}

export function createFakeOAuth(): FakeOAuth {
  const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 })
  const exported = publicKey.export({ format: 'jwk' })
  if (typeof exported !== 'object' || exported === null) {
    throw new Error('Could not export the fake signing key.')
  }
  exported.kid = 'authvora-fake'
  exported.alg = 'RS256'
  exported.use = 'sig'
  const jwk = exported
  const profiles = new Map<OAuthProviderId, StoredProfile>()
  const byChallenge = new Map<string, OAuthAuthorizationBinding>()
  const audiences = new Map<OAuthProviderId, string>()
  const issuers = new Map<OAuthProviderId, string>()
  const access = new Map<string, { provider: OAuthProviderId; binding: OAuthAuthorizationBinding }>()

  function takeAudience(provider: OAuthProviderId, clientId: string): string {
    const override = audiences.get(provider)
    if (!override) return clientId
    audiences.delete(provider)
    return override
  }

  function takeIssuer(provider: OAuthProviderId, fallback: string | undefined): string | undefined {
    const override = issuers.get(provider)
    if (override === undefined) return fallback
    issuers.delete(provider)
    return override
  }

  const transport: OAuthTransport = {
    bindAuthorization(binding) {
      if (binding.codeChallenge) byChallenge.set(binding.codeChallenge, binding)
    },
    async fetch(url, init) {
      const parsed = new URL(url)
      const fields = await formFields(url, init)
      if (parsed.hostname === 'www.googleapis.com' && parsed.pathname === '/oauth2/v3/certs') return json({ keys: [jwk] })
      if (parsed.hostname === 'appleid.apple.com' && parsed.pathname === '/auth/keys') return json({ keys: [jwk] })
      if (parsed.hostname === 'oauth2.googleapis.com' && parsed.pathname === '/token') {
        return tokenResponse('google', fields, privateKey, byChallenge, profiles, access, takeAudience, takeIssuer)
      }
      if (parsed.hostname === 'appleid.apple.com' && parsed.pathname === '/auth/token') {
        return tokenResponse('apple', fields, privateKey, byChallenge, profiles, access, takeAudience, takeIssuer)
      }
      if (parsed.hostname === 'github.com' && parsed.pathname === '/login/oauth/access_token') {
        return tokenResponse('github', fields, privateKey, byChallenge, profiles, access, takeAudience, takeIssuer)
      }
      if (parsed.hostname === 'graph.facebook.com' && parsed.pathname.endsWith('/oauth/access_token')) {
        return tokenResponse('facebook', fields, privateKey, byChallenge, profiles, access, takeAudience, takeIssuer)
      }
      const session = access.get(bearer(init))
      if (parsed.hostname === 'api.github.com' && parsed.pathname === '/user') return githubUser(session, profiles)
      if (parsed.hostname === 'api.github.com' && parsed.pathname === '/user/emails') return githubEmails(session, profiles)
      if (parsed.hostname === 'graph.facebook.com' && parsed.pathname.endsWith('/me')) return facebookMe(session, profiles)
      if (parsed.hostname === 'graph.facebook.com' && parsed.pathname.endsWith('/debug_token')) {
        const token = parsed.searchParams.get('input_token') ?? ''
        return facebookDebug(access.get(token), profiles, takeAudience)
      }
      return json({ error: 'not_found' }, 404)
    },
  }

  return {
    transport,
    identify(provider, profile) {
      profiles.set(provider, {
        subject: profile.subject,
        email: profile.email ?? null,
        emailVerified: profile.emailVerified ?? Boolean(profile.email),
        givenName: profile.givenName ?? null,
        familyName: profile.familyName ?? null,
        name: profile.name ?? null,
        emails: profile.emails,
      })
    },
    audience(provider, audience) {
      audiences.set(provider, audience)
    },
    issuer(provider, issuer) {
      issuers.set(provider, issuer)
    },
  }
}

function tokenResponse(
  provider: OAuthProviderId,
  fields: URLSearchParams,
  privateKey: KeyObject,
  byChallenge: Map<string, OAuthAuthorizationBinding>,
  profiles: Map<OAuthProviderId, StoredProfile>,
  access: Map<string, { provider: OAuthProviderId; binding: OAuthAuthorizationBinding }>,
  takeAudience: (provider: OAuthProviderId, clientId: string) => string,
  takeIssuer: (provider: OAuthProviderId, fallback: string | undefined) => string | undefined,
): Response {
  const verifier = fields.get('code_verifier') ?? ''
  if (!verifier) return json({ error: 'invalid_grant' }, 400)
  const challenge = createHash('sha256').update(verifier).digest('base64url')
  const binding = byChallenge.get(challenge)
  const profile = profiles.get(provider)
  if (!binding || binding.provider !== provider || !profile) return json({ error: 'invalid_grant' }, 400)
  const token = randomBytes(32).toString('base64url')
  access.set(token, { provider, binding })
  const body: Record<string, unknown> = { access_token: token, token_type: 'Bearer', expires_in: 3600 }
  const issuer = takeIssuer(provider, ISSUERS[provider])
  if (issuer) {
    const now = Math.floor(Date.now() / 1000)
    const claims: Record<string, unknown> = {
      iss: issuer,
      aud: takeAudience(provider, binding.clientId),
      sub: profile.subject,
      iat: now,
      exp: now + 3600,
    }
    if (binding.nonce) claims.nonce = binding.nonce
    if (profile.email) {
      claims.email = profile.email
      claims.email_verified = profile.emailVerified
    }
    if (profile.givenName) claims.given_name = profile.givenName
    if (profile.familyName) claims.family_name = profile.familyName
    if (profile.name) claims.name = profile.name
    body.id_token = signRs256(privateKey, claims)
  }
  return json(body)
}

function githubUser(
  session: { provider: OAuthProviderId } | undefined,
  profiles: Map<OAuthProviderId, StoredProfile>,
): Response {
  if (!session || session.provider !== 'github') return json({ message: 'Bad credentials' }, 401)
  const profile = profiles.get('github')
  if (!profile) return json({ message: 'Bad credentials' }, 401)
  const id = /^[0-9]+$/.test(profile.subject) ? Number(profile.subject) : profile.subject
  const name = profile.name ?? [profile.givenName, profile.familyName].filter(Boolean).join(' ')
  return json({ id, name: name || null })
}

function githubEmails(
  session: { provider: OAuthProviderId; binding: OAuthAuthorizationBinding } | undefined,
  profiles: Map<OAuthProviderId, StoredProfile>,
): Response {
  if (!session || session.provider !== 'github') return json({ message: 'Bad credentials' }, 401)
  const profile = profiles.get('github')
  if (!profile) return json([], 200)
  if (profile.emails) return json(profile.emails, 200)
  if (!profile.email) return json([], 200)
  return json([{ email: profile.email, primary: true, verified: profile.emailVerified }], 200)
}

function facebookMe(
  session: { provider: OAuthProviderId } | undefined,
  profiles: Map<OAuthProviderId, StoredProfile>,
): Response {
  if (!session || session.provider !== 'facebook') return json({ error: { message: 'Invalid' } }, 401)
  const profile = profiles.get('facebook')
  if (!profile) return json({ error: { message: 'Invalid' } }, 400)
  const body: Record<string, unknown> = { id: profile.subject }
  if (profile.email) body.email = profile.email
  if (profile.givenName) body.first_name = profile.givenName
  if (profile.familyName) body.last_name = profile.familyName
  return json(body)
}

function facebookDebug(
  session: { provider: OAuthProviderId; binding: OAuthAuthorizationBinding } | undefined,
  profiles: Map<OAuthProviderId, StoredProfile>,
  takeAudience: (provider: OAuthProviderId, clientId: string) => string,
): Response {
  if (!session || session.provider !== 'facebook') return json({ data: { is_valid: false } }, 200)
  const profile = profiles.get('facebook')
  if (!profile) return json({ data: { is_valid: false } }, 200)
  return json({
    data: {
      app_id: takeAudience('facebook', session.binding.clientId),
      is_valid: true,
      user_id: profile.subject,
    },
  })
}

function signRs256(privateKey: KeyObject, claims: Record<string, unknown>): string {
  const header = Buffer.from(JSON.stringify({ alg: 'RS256', typ: 'JWT', kid: 'authvora-fake' })).toString('base64url')
  const payload = Buffer.from(JSON.stringify(claims)).toString('base64url')
  const data = `${header}.${payload}`
  const signature = sign('sha256', Buffer.from(data), privateKey)
  return `${data}.${signature.toString('base64url')}`
}

async function formFields(url: string, init?: RequestInit): Promise<URLSearchParams> {
  if (!init?.body) return new URL(url).searchParams
  if (typeof init.body === 'string') return new URLSearchParams(init.body)
  if (init.body instanceof URLSearchParams) return init.body
  return new URL(url).searchParams
}

function bearer(init?: RequestInit): string {
  const headers = new Headers(init?.headers)
  const match = /^Bearer\s+(\S+)$/i.exec(headers.get('authorization') ?? '')
  return match?.[1] ?? ''
}

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json', 'cache-control': 'no-store' },
  })
}
