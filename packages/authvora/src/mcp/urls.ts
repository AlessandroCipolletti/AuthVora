import { AuthvoraError } from '../errors.js'
import { AUTHVORA_VERSION } from '../version.js'

const SCOPE_PATTERN = /^[A-Za-z0-9][A-Za-z0-9:._/-]{0,63}$/

export interface McpAuthorizationServerMetadata {
  issuer: string
  authorization_endpoint: string
  token_endpoint: string
  registration_endpoint: string
  revocation_endpoint: string
  response_types_supported: ['code']
  grant_types_supported: ['authorization_code', 'refresh_token']
  code_challenge_methods_supported: ['S256']
  token_endpoint_auth_methods_supported: ['none', 'client_secret_basic', 'client_secret_post']
  scopes_supported: string[]
  authvora_version: string
}

export function parseScopeList(value: string | readonly string[] | undefined, code: 'INVALID_CONFIG' | 'INVALID_INPUT'): string[] {
  const raw = value === undefined ? [] : typeof value === 'string' ? value.split(/[\s,]+/) : [...value]
  const scopes: string[] = []
  for (const token of raw) {
    if (typeof token !== 'string') throw new AuthvoraError(code, 'Scope is invalid.')
    const scope = token.trim()
    if (!scope) continue
    if (!SCOPE_PATTERN.test(scope) || scopes.length >= 32) throw new AuthvoraError(code, 'Scope is invalid.')
    if (!scopes.includes(scope)) scopes.push(scope)
  }
  return scopes
}

export function cleanIssuer(value: string | undefined): string | undefined {
  if (value === undefined || value.trim() === '') return undefined
  const url = parsedUrl(value.trim(), 'INVALID_CONFIG', 'MCP public base URL')
  if (url.search || url.hash) throw new AuthvoraError('INVALID_CONFIG', 'MCP public base URL must not include a query or hash.')
  const path = url.pathname === '/' ? '' : url.pathname.replace(/\/$/, '')
  return `${url.origin}${path}`
}

export function cleanLoginUrl(value: string | undefined): string | undefined {
  if (value === undefined || value.trim() === '') return undefined
  const url = parsedUrl(value.trim(), 'INVALID_CONFIG', 'MCP login URL')
  if (url.hash) throw new AuthvoraError('INVALID_CONFIG', 'MCP login URL must not include a hash.')
  return url.toString()
}

export function parseRedirectOrigins(value: string | readonly string[] | undefined): string[] {
  const raw = value === undefined ? [] : typeof value === 'string' ? value.split(',') : [...value]
  const origins: string[] = []
  for (const token of raw) {
    if (typeof token !== 'string') throw new AuthvoraError('INVALID_CONFIG', 'MCP redirect origin is invalid.')
    const trimmed = token.trim()
    if (!trimmed) continue
    const url = parsedUrl(trimmed, 'INVALID_CONFIG', 'MCP redirect origin')
    if (url.username || url.password || url.hash || url.search || (url.pathname !== '/' && url.pathname !== '')) {
      throw new AuthvoraError('INVALID_CONFIG', 'MCP redirect origin must be an origin without a path.')
    }
    if (!origins.includes(url.origin)) origins.push(url.origin)
  }
  return origins
}

export function canonicalRedirect(value: string): string | null {
  const trimmed = value.trim()
  if (!trimmed || trimmed.length > 2048 || /[\s\\]/.test(trimmed) || trimmed.includes('\0')) return null
  let url: URL
  try {
    url = new URL(trimmed)
  } catch {
    return null
  }
  if (url.username || url.password || url.hash) return null
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return null
  return `${url.origin}${url.pathname}${url.search}`
}

export function assertClientRedirect(value: string, origins: readonly string[]): string {
  const canonical = canonicalRedirect(value)
  if (!canonical) throw new AuthvoraError('INVALID_INPUT', 'Redirect URI is invalid.')
  const url = new URL(canonical)
  if (!redirectAllowed(url, origins)) throw new AuthvoraError('OPEN_REDIRECT', 'Redirect URI is not allowed.')
  return canonical
}

export function assertHookRedirect(value: string, origins: readonly string[]): string {
  const canonical = canonicalRedirect(value)
  if (!canonical) throw new AuthvoraError('OPEN_REDIRECT', 'Redirect is not allowed.')
  const url = new URL(canonical)
  if (!redirectAllowed(url, origins)) throw new AuthvoraError('OPEN_REDIRECT', 'Redirect is not allowed.')
  return canonical
}

/**
 * Login return and continue URLs are built from the issuer.
 * A configured public base must match that origin. Otherwise only loopback is allowed.
 */
export function assertTrustedIssuer(issuer: string, publicBaseUrl: string | undefined): void {
  const url = new URL(issuer)
  if (publicBaseUrl) {
    if (new URL(publicBaseUrl).origin !== url.origin) {
      throw new AuthvoraError('OPEN_REDIRECT', 'Redirect is not allowed.')
    }
    return
  }
  if (!isLoopback(url)) throw new AuthvoraError('OPEN_REDIRECT', 'Redirect is not allowed.')
}

export function continueUrl(issuer: string, sessionId: string): string {
  const url = new URL(`${issuer.replace(/\/$/, '')}/mcp/oauth/continue`)
  url.searchParams.set('sessionId', sessionId)
  return url.toString()
}

export function loginRedirect(loginUrl: string, returnTo: string): string {
  const url = new URL(loginUrl)
  url.searchParams.set('returnUrl', returnTo)
  return url.toString()
}

export function clientRedirect(redirectUri: string, code: string, state: string | null): string {
  const url = new URL(redirectUri)
  url.searchParams.set('code', code)
  if (state) url.searchParams.set('state', state)
  return url.toString()
}

export function authorizationServerMetadata(issuer: string, scopes: readonly string[]): McpAuthorizationServerMetadata {
  const base = issuer.replace(/\/$/, '')
  return {
    issuer: base,
    authorization_endpoint: `${base}/mcp/oauth/authorize`,
    token_endpoint: `${base}/mcp/oauth/token`,
    registration_endpoint: `${base}/mcp/oauth/register`,
    revocation_endpoint: `${base}/mcp/oauth/revoke`,
    response_types_supported: ['code'],
    grant_types_supported: ['authorization_code', 'refresh_token'],
    code_challenge_methods_supported: ['S256'],
    token_endpoint_auth_methods_supported: ['none', 'client_secret_basic', 'client_secret_post'],
    scopes_supported: [...scopes],
    authvora_version: AUTHVORA_VERSION,
  }
}

export function mcpAuthorizeUrl(input: {
  issuer: string
  clientId: string
  redirectUri: string
  codeChallenge: string
  state: string
  scope?: string
}): string {
  const url = new URL(`${input.issuer.replace(/\/$/, '')}/mcp/oauth/authorize`)
  url.searchParams.set('response_type', 'code')
  url.searchParams.set('client_id', input.clientId)
  url.searchParams.set('redirect_uri', input.redirectUri)
  url.searchParams.set('code_challenge_method', 'S256')
  url.searchParams.set('code_challenge', input.codeChallenge)
  url.searchParams.set('state', input.state)
  if (input.scope) url.searchParams.set('scope', input.scope)
  return url.toString()
}

export function readAuthorizationRedirect(location: string): { code: string | null; state: string | null; error: string | null } {
  const url = new URL(location)
  return {
    code: url.searchParams.get('code'),
    state: url.searchParams.get('state'),
    error: url.searchParams.get('error'),
  }
}

function redirectAllowed(url: URL, origins: readonly string[]): boolean {
  if (url.protocol === 'http:' && !isLoopback(url)) return false
  if (isLoopback(url)) return true
  return origins.includes(url.origin)
}

function isLoopback(url: URL): boolean {
  const host = url.hostname.replace(/^\[|\]$/g, '').toLowerCase()
  return host === 'localhost' || host === '127.0.0.1' || host === '::1'
}

function parsedUrl(value: string, code: 'INVALID_CONFIG' | 'INVALID_INPUT', label: string): URL {
  if (value.length > 2048 || /[\s\\]/.test(value) || value.includes('\0')) {
    throw new AuthvoraError(code, `${label} is invalid.`)
  }
  let url: URL
  try {
    url = new URL(value)
  } catch {
    throw new AuthvoraError(code, `${label} is invalid.`)
  }
  if ((url.protocol !== 'http:' && url.protocol !== 'https:') || url.username || url.password) {
    throw new AuthvoraError(code, `${label} is invalid.`)
  }
  return url
}
