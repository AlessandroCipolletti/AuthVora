import { createPrivateKey, sign as cryptoSign } from 'node:crypto'
import { AuthvoraError } from '../errors.js'
import { verifyProviderIdToken } from './oidc.js'
import { normalizePem } from './settings.js'
import type { OAuthProfile, OAuthProviderId, OAuthTransport, ResolvedOAuthSettings } from './types.js'

const FACEBOOK_VERSION = 'v23.0'
const ALLOWED_HOSTS = new Set([
  'accounts.google.com',
  'oauth2.googleapis.com',
  'www.googleapis.com',
  'www.facebook.com',
  'graph.facebook.com',
  'github.com',
  'api.github.com',
  'appleid.apple.com',
])

export interface ProviderExchangeInput {
  code: string
  redirectUri: string
  codeVerifier: string
  nonce?: string
  now: Date
  transport?: OAuthTransport
  settings: ResolvedOAuthSettings
}

export function buildAuthorizeUrl(
  provider: OAuthProviderId,
  input: { clientId: string; redirectUri: string; state: string; codeChallenge: string; nonce?: string },
): string {
  const params = new URLSearchParams({
    client_id: input.clientId,
    redirect_uri: input.redirectUri,
    response_type: 'code',
    state: input.state,
    code_challenge: input.codeChallenge,
    code_challenge_method: 'S256',
  })
  if (provider === 'google') {
    params.set('scope', 'openid email profile')
    if (input.nonce) params.set('nonce', input.nonce)
    return `https://accounts.google.com/o/oauth2/v2/auth?${params.toString()}`
  }
  if (provider === 'facebook') {
    params.set('scope', 'email,public_profile')
    return `https://www.facebook.com/${FACEBOOK_VERSION}/dialog/oauth?${params.toString()}`
  }
  if (provider === 'github') {
    params.set('scope', 'read:user user:email')
    return `https://github.com/login/oauth/authorize?${params.toString()}`
  }
  params.set('scope', 'name email')
  params.set('response_mode', 'form_post')
  if (input.nonce) params.set('nonce', input.nonce)
  return `https://appleid.apple.com/auth/authorize?${params.toString()}`
}

export async function exchangeCode(provider: OAuthProviderId, input: ProviderExchangeInput): Promise<OAuthProfile> {
  if (provider === 'google') return exchangeGoogle(input)
  if (provider === 'facebook') return exchangeFacebook(input)
  if (provider === 'github') return exchangeGithub(input)
  return exchangeApple(input)
}

async function exchangeGoogle(input: ProviderExchangeInput): Promise<OAuthProfile> {
  const client = input.settings.google
  const token = await postForm('https://oauth2.googleapis.com/token', input.transport, {
    grant_type: 'authorization_code',
    code: input.code,
    redirect_uri: input.redirectUri,
    client_id: required(client.clientId),
    client_secret: required(client.clientSecret),
    code_verifier: input.codeVerifier,
  })
  const claims = await verifyProviderIdToken(
    record(token).id_token,
    'https://www.googleapis.com/oauth2/v3/certs',
    {
      issuer: ['https://accounts.google.com', 'accounts.google.com'],
      audience: required(client.clientId),
      nonce: input.nonce,
      now: input.now,
    },
    input.transport,
    fetchJson,
  )
  return profileFromClaims(claims, false)
}

async function exchangeApple(input: ProviderExchangeInput): Promise<OAuthProfile> {
  const client = input.settings.apple
  const clientId = required(client.clientId)
  const token = await postForm('https://appleid.apple.com/auth/token', input.transport, {
    grant_type: 'authorization_code',
    code: input.code,
    redirect_uri: input.redirectUri,
    client_id: clientId,
    client_secret: appleClientSecret(client, input.now),
    code_verifier: input.codeVerifier,
  })
  const claims = await verifyProviderIdToken(
    record(token).id_token,
    'https://appleid.apple.com/auth/keys',
    {
      issuer: 'https://appleid.apple.com',
      audience: clientId,
      nonce: input.nonce,
      now: input.now,
    },
    input.transport,
    fetchJson,
  )
  return profileFromClaims(claims, true)
}

async function exchangeFacebook(input: ProviderExchangeInput): Promise<OAuthProfile> {
  const client = input.settings.facebook
  const clientId = required(client.clientId)
  const clientSecret = required(client.clientSecret)
  const token = record(await postForm(`https://graph.facebook.com/${FACEBOOK_VERSION}/oauth/access_token`, input.transport, {
    client_id: clientId,
    client_secret: clientSecret,
    redirect_uri: input.redirectUri,
    code: input.code,
    code_verifier: input.codeVerifier,
  }))
  const accessToken = typeof token.access_token === 'string' ? token.access_token : ''
  if (!accessToken) throw new AuthvoraError('OAUTH_CODE_INVALID', 'OAuth sign-in could not be completed.')
  const me = record(await fetchJson(`https://graph.facebook.com/${FACEBOOK_VERSION}/me?fields=id,email,first_name,last_name`, input.transport, {
    headers: { authorization: `Bearer ${accessToken}`, accept: 'application/json' },
  }))
  const debugUrl = new URL(`https://graph.facebook.com/${FACEBOOK_VERSION}/debug_token`)
  debugUrl.searchParams.set('input_token', accessToken)
  debugUrl.searchParams.set('access_token', `${clientId}|${clientSecret}`)
  const debug = record(await fetchJson(debugUrl.toString(), input.transport))
  const data = record(debug.data)
  if (data.is_valid !== true || data.app_id !== clientId) {
    throw new AuthvoraError('OAUTH_TOKEN_INVALID', 'OAuth token is invalid.')
  }
  const subject = text(me.id)
  if (!subject || text(data.user_id) !== subject) {
    throw new AuthvoraError('OAUTH_TOKEN_INVALID', 'OAuth token is invalid.')
  }
  const email = text(me.email)
  return {
    subject,
    email,
    emailVerified: Boolean(email),
    givenName: text(me.first_name),
    familyName: text(me.last_name),
  }
}

async function exchangeGithub(input: ProviderExchangeInput): Promise<OAuthProfile> {
  const client = input.settings.github
  const token = record(await postForm('https://github.com/login/oauth/access_token', input.transport, {
    grant_type: 'authorization_code',
    code: input.code,
    redirect_uri: input.redirectUri,
    client_id: required(client.clientId),
    client_secret: required(client.clientSecret),
    code_verifier: input.codeVerifier,
  }, { accept: 'application/json' }))
  const accessToken = typeof token.access_token === 'string' ? token.access_token : ''
  if (!accessToken) throw new AuthvoraError('OAUTH_CODE_INVALID', 'OAuth sign-in could not be completed.')
  const headers = {
    authorization: `Bearer ${accessToken}`,
    accept: 'application/vnd.github+json',
    'user-agent': 'authvora',
    'x-github-api-version': '2022-11-28',
  }
  const user = record(await fetchJson('https://api.github.com/user', input.transport, { headers }))
  const emails = await fetchJson('https://api.github.com/user/emails', input.transport, { headers })
  const subject = text(user.id)
  if (!subject) throw new AuthvoraError('OAUTH_TOKEN_INVALID', 'OAuth token is invalid.')
  const picked = pickGithubEmail(emails, client.requireVerifiedEmail)
  const name = splitName(text(user.name))
  return {
    subject,
    email: picked?.email ?? null,
    emailVerified: picked?.verified ?? false,
    givenName: name.givenName,
    familyName: name.familyName,
  }
}

function pickGithubEmail(value: unknown, requireVerified: boolean): { email: string; verified: boolean } | undefined {
  if (!Array.isArray(value)) return undefined
  const rows = value.filter((row) => row && typeof row === 'object' && !Array.isArray(row)) as Array<Record<string, unknown>>
  const usable = rows.filter((row) => typeof row.email === 'string' && row.email.trim() !== '')
  if (requireVerified) {
    const primary = usable.find((row) => row.primary === true && row.verified === true)
    return primary ? { email: String(primary.email), verified: true } : undefined
  }
  const primary = usable.find((row) => row.primary === true) ?? usable[0]
  if (!primary) return undefined
  return { email: String(primary.email), verified: primary.verified === true }
}

function profileFromClaims(claims: Record<string, unknown>, apple: boolean): OAuthProfile {
  const email = text(claims.email)
  const verifiedFlag = claims.email_verified
  const verified = verifiedFlag === true || verifiedFlag === 'true' || (apple && email !== null && verifiedFlag === undefined)
  const explicitFalse = verifiedFlag === false || verifiedFlag === 'false'
  const names = namesFromClaims(claims)
  return {
    subject: text(claims.sub) ?? '',
    email: email && verified && !explicitFalse ? email : null,
    emailVerified: Boolean(email && verified && !explicitFalse),
    givenName: names.givenName,
    familyName: names.familyName,
  }
}

function namesFromClaims(claims: Record<string, unknown>): { givenName: string | null; familyName: string | null } {
  const given = text(claims.given_name)
  const family = text(claims.family_name)
  if (given || family) return { givenName: given, familyName: family }
  return splitName(text(claims.name))
}

function splitName(name: string | null): { givenName: string | null; familyName: string | null } {
  if (!name) return { givenName: null, familyName: null }
  const space = name.indexOf(' ')
  if (space === -1) return { givenName: name, familyName: null }
  const family = name.slice(space + 1).trim()
  return { givenName: name.slice(0, space), familyName: family || null }
}

function appleClientSecret(client: ResolvedOAuthSettings['apple'], now: Date): string {
  const clientId = required(client.clientId)
  const teamId = required(client.teamId)
  const keyId = required(client.keyId)
  const pem = client.privateKey
  if (!pem) throw new AuthvoraError('INVALID_CONFIG', 'Apple client configuration is invalid.')
  let key
  try {
    key = createPrivateKey(normalizePem(pem))
  } catch {
    throw new AuthvoraError('INVALID_CONFIG', 'Apple client configuration is invalid.')
  }
  const issuedAt = Math.floor(now.getTime() / 1000)
  const header = base64Url(JSON.stringify({ alg: 'ES256', kid: keyId, typ: 'JWT' }))
  const payload = base64Url(JSON.stringify({
    iss: teamId,
    iat: issuedAt,
    exp: issuedAt + 60 * 60 * 24 * 180,
    aud: 'https://appleid.apple.com',
    sub: clientId,
  }))
  const data = `${header}.${payload}`
  try {
    const signature = cryptoSign('sha256', Buffer.from(data), { key, dsaEncoding: 'ieee-p1363' })
    return `${data}.${signature.toString('base64url')}`
  } catch {
    throw new AuthvoraError('INVALID_CONFIG', 'Apple client configuration is invalid.')
  }
}

async function postForm(
  url: string,
  transport: OAuthTransport | undefined,
  fields: Record<string, string>,
  extraHeaders: Record<string, string> = {},
): Promise<unknown> {
  const body = new URLSearchParams(fields)
  return fetchJson(url, transport, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded', accept: 'application/json', ...extraHeaders },
    body,
  })
}

async function fetchJson(url: string, transport: OAuthTransport | undefined, init: RequestInit = {}): Promise<unknown> {
  const response = await providerRequest(url, transport, init)
  if (response.status === 400 || response.status === 401) {
    throw new AuthvoraError('OAUTH_CODE_INVALID', 'OAuth sign-in could not be completed.')
  }
  if (!response.ok) throw new AuthvoraError('OAUTH_PROVIDER_UNAVAILABLE', 'OAuth provider could not be reached.')
  try {
    return await response.json()
  } catch {
    throw new AuthvoraError('OAUTH_PROVIDER_UNAVAILABLE', 'OAuth provider could not be reached.')
  }
}

async function providerRequest(url: string, transport: OAuthTransport | undefined, init: RequestInit): Promise<Response> {
  let parsed: URL
  try {
    parsed = new URL(url)
  } catch {
    throw new AuthvoraError('OAUTH_PROVIDER_UNAVAILABLE', 'OAuth provider could not be reached.')
  }
  if (parsed.protocol !== 'https:' || !ALLOWED_HOSTS.has(parsed.hostname)) {
    throw new AuthvoraError('OAUTH_PROVIDER_UNAVAILABLE', 'OAuth provider could not be reached.')
  }
  const fetchImpl = transport?.fetch ?? globalThis.fetch
  try {
    return await fetchImpl(url, { ...init, redirect: 'error', signal: init.signal ?? AbortSignal.timeout(10_000) })
  } catch {
    throw new AuthvoraError('OAUTH_PROVIDER_UNAVAILABLE', 'OAuth provider could not be reached.')
  }
}

function record(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return {}
  return value as Record<string, unknown>
}

function text(value: unknown): string | null {
  if (typeof value === 'number' && Number.isFinite(value)) return String(value)
  if (typeof value !== 'string') return null
  const trimmed = value.trim()
  return trimmed.length > 0 ? trimmed : null
}

function required(value: string | undefined): string {
  if (!value) throw new AuthvoraError('LOGIN_METHOD_DISABLED', 'Login method is not enabled.')
  return value
}

function base64Url(value: string): string {
  return Buffer.from(value).toString('base64url')
}
