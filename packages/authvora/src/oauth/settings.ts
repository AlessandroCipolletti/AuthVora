import { createPrivateKey } from 'node:crypto'
import { AuthvoraError } from '../errors.js'
import {
  OAUTH_PROVIDER_IDS,
  type AppleClientInput,
  type AppleClientSettings,
  type OAuthClientInput,
  type OAuthClientSettings,
  type OAuthProviderId,
  type OAuthSettingsInput,
  type ResolvedOAuthSettings,
} from './types.js'

const EMPTY_CLIENT: OAuthClientSettings = { redirectUris: [] }

export function normalizePem(value: string): string {
  return value.trim().replace(/\\n/g, '\n')
}

export function applePrivateKeyUsable(value: string | undefined): boolean {
  if (!value || value.trim() === '') return false
  try {
    createPrivateKey(normalizePem(value))
    return true
  } catch {
    return false
  }
}

export function clientConfigured(client: OAuthClientSettings): boolean {
  return Boolean(client.clientId && client.clientSecret && client.redirectUris.length > 0)
}

export function appleConfigured(client: AppleClientSettings): boolean {
  return Boolean(
    client.clientId && client.teamId && client.keyId && client.redirectUris.length > 0 && applePrivateKeyUsable(client.privateKey),
  )
}

export function providerConfigured(settings: ResolvedOAuthSettings, provider: OAuthProviderId): boolean {
  if (provider === 'apple') return appleConfigured(settings.apple)
  return clientConfigured(settings[provider])
}

export function resolveOAuthSettings(input: OAuthSettingsInput | undefined, env: NodeJS.ProcessEnv): ResolvedOAuthSettings {
  if (input) {
    return {
      returnUrls: urlList(input.returnUrls, 'oauth return URL'),
      transport: input.transport,
      google: clientFromInput(input.google),
      facebook: clientFromInput(input.facebook),
      github: {
        ...clientFromInput(input.github),
        requireVerifiedEmail: input.github?.requireVerifiedEmail !== false,
      },
      apple: appleFromInput(input.apple),
    }
  }
  return {
    returnUrls: urlList(splitList(env.AUTHVORA_OAUTH_RETURN_URLS), 'oauth return URL'),
    google: clientFromEnv(env.AUTHVORA_GOOGLE_CLIENT_ID, env.AUTHVORA_GOOGLE_CLIENT_SECRET, env.AUTHVORA_GOOGLE_REDIRECT_URI),
    facebook: clientFromEnv(env.AUTHVORA_FACEBOOK_CLIENT_ID, env.AUTHVORA_FACEBOOK_CLIENT_SECRET, env.AUTHVORA_FACEBOOK_REDIRECT_URI),
    github: {
      ...clientFromEnv(env.AUTHVORA_GITHUB_CLIENT_ID, env.AUTHVORA_GITHUB_CLIENT_SECRET, env.AUTHVORA_GITHUB_REDIRECT_URI),
      requireVerifiedEmail: envFlag(env.AUTHVORA_GITHUB_REQUIRE_VERIFIED_EMAIL, 'AUTHVORA_GITHUB_REQUIRE_VERIFIED_EMAIL', true),
    },
    apple: appleFromEnv(env),
  }
}

export function publicOAuthConfig(settings: ResolvedOAuthSettings): Record<string, unknown> {
  return {
    returnUrls: [...settings.returnUrls],
    google: publicClient(settings.google),
    facebook: publicClient(settings.facebook),
    github: { ...publicClient(settings.github), requireVerifiedEmail: settings.github.requireVerifiedEmail },
    apple: {
      configured: appleConfigured(settings.apple),
      redirectUris: [...settings.apple.redirectUris],
      hasPrivateKey: Boolean(settings.apple.privateKey),
    },
  }
}

function publicClient(client: OAuthClientSettings): { configured: boolean; redirectUris: string[] } {
  return { configured: clientConfigured(client), redirectUris: [...client.redirectUris] }
}

function clientFromInput(input: OAuthClientInput | undefined): OAuthClientSettings {
  if (!input) return { ...EMPTY_CLIENT }
  return {
    clientId: clean(input.clientId),
    clientSecret: clean(input.clientSecret),
    redirectUris: mergeUris(input.redirectUri, input.redirectUris),
  }
}

function clientFromEnv(id: string | undefined, secret: string | undefined, redirect: string | undefined): OAuthClientSettings {
  return {
    clientId: clean(id),
    clientSecret: clean(secret),
    redirectUris: mergeUris(redirect, undefined),
  }
}

function appleFromInput(input: AppleClientInput | undefined): AppleClientSettings {
  if (!input) return { redirectUris: [] }
  return {
    clientId: clean(input.clientId),
    teamId: clean(input.teamId),
    keyId: clean(input.keyId),
    privateKey: clean(input.privateKey),
    redirectUris: mergeUris(input.redirectUri, input.redirectUris),
  }
}

function appleFromEnv(env: NodeJS.ProcessEnv): AppleClientSettings {
  return {
    clientId: clean(env.AUTHVORA_APPLE_CLIENT_ID),
    teamId: clean(env.AUTHVORA_APPLE_TEAM_ID),
    keyId: clean(env.AUTHVORA_APPLE_KEY_ID),
    privateKey: clean(env.AUTHVORA_APPLE_PRIVATE_KEY),
    redirectUris: mergeUris(env.AUTHVORA_APPLE_REDIRECT_URI, undefined),
  }
}

function envFlag(value: string | undefined, label: string, fallback: boolean): boolean {
  if (value === undefined || value.trim() === '') return fallback
  if (value.trim() === 'true') return true
  if (value.trim() === 'false') return false
  throw new AuthvoraError('INVALID_CONFIG', `${label} must be true or false.`)
}

function clean(value: string | undefined): string | undefined {
  if (typeof value !== 'string') return undefined
  const trimmed = value.trim()
  return trimmed.length > 0 ? trimmed : undefined
}

function splitList(value: string | undefined): string[] {
  if (!value) return []
  return value.split(',').map((token) => token.trim()).filter((token) => token.length > 0)
}

function mergeUris(primary: string | undefined, extra: readonly string[] | undefined): string[] {
  return urlList([primary, ...(extra ?? [])], 'OAuth redirect URI')
}

function urlList(values: readonly (string | undefined)[] | undefined, label: string): string[] {
  const out: string[] = []
  for (const value of values ?? []) {
    if (typeof value !== 'string') continue
    const trimmed = value.trim()
    if (!trimmed || out.includes(trimmed)) continue
    assertHttpUrl(trimmed, label)
    out.push(trimmed)
  }
  return out
}

export function assertHttpUrl(value: string, label: string): void {
  if (value.length > 2048 || /[\s\\]/.test(value) || value.includes('\0')) {
    throw new AuthvoraError('INVALID_CONFIG', `${label} must be an absolute http(s) URL.`)
  }
  let url: URL
  try {
    url = new URL(value)
  } catch {
    throw new AuthvoraError('INVALID_CONFIG', `${label} must be an absolute http(s) URL.`)
  }
  if ((url.protocol !== 'http:' && url.protocol !== 'https:') || url.username || url.password || url.hash) {
    throw new AuthvoraError('INVALID_CONFIG', `${label} must be an absolute http(s) URL.`)
  }
}

export function insecureUrls(settings: ResolvedOAuthSettings): string[] {
  const urls = [
    ...settings.returnUrls,
    ...settings.google.redirectUris,
    ...settings.facebook.redirectUris,
    ...settings.github.redirectUris,
    ...settings.apple.redirectUris,
  ]
  return urls.filter((url) => url.startsWith('http://'))
}

export const OAUTH_PROVIDERS = OAUTH_PROVIDER_IDS
