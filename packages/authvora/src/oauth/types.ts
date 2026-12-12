import type { RequestContext } from '../identity/types.js'

export const OAUTH_PROVIDER_IDS = ['google', 'facebook', 'github', 'apple'] as const

export type OAuthProviderId = (typeof OAUTH_PROVIDER_IDS)[number]

export function isOAuthProviderId(value: string): value is OAuthProviderId {
  return (OAUTH_PROVIDER_IDS as readonly string[]).includes(value)
}

export interface OAuthAuthorizationBinding {
  provider: OAuthProviderId
  clientId: string
  redirectUri: string
  nonce?: string
  codeChallenge?: string
}

/** Test double hook. Production must not set this. */
export interface OAuthTransport {
  fetch(url: string, init?: RequestInit): Promise<Response>
  bindAuthorization?(binding: OAuthAuthorizationBinding): void
}

export interface OAuthProfile {
  subject: string
  email: string | null
  emailVerified: boolean
  givenName: string | null
  familyName: string | null
}

export interface OAuthClientInput {
  clientId?: string
  clientSecret?: string
  redirectUri?: string
  redirectUris?: readonly string[]
}

export interface AppleClientInput {
  clientId?: string
  teamId?: string
  keyId?: string
  privateKey?: string
  redirectUri?: string
  redirectUris?: readonly string[]
}

export interface OAuthSettingsInput {
  returnUrls?: readonly string[]
  transport?: OAuthTransport
  google?: OAuthClientInput
  facebook?: OAuthClientInput
  github?: OAuthClientInput & { requireVerifiedEmail?: boolean }
  apple?: AppleClientInput
}

export interface OAuthClientSettings {
  clientId?: string
  clientSecret?: string
  redirectUris: readonly string[]
}

export interface AppleClientSettings {
  clientId?: string
  teamId?: string
  keyId?: string
  privateKey?: string
  redirectUris: readonly string[]
}

export interface ResolvedOAuthSettings {
  returnUrls: readonly string[]
  transport?: OAuthTransport
  google: OAuthClientSettings
  facebook: OAuthClientSettings
  github: OAuthClientSettings & { requireVerifiedEmail: boolean }
  apple: AppleClientSettings
}

export interface OAuthAuthorizeInput {
  redirectUri?: string
  returnUrl?: string
  acceptedTermsAndPrivacy?: boolean
  linkAccessToken?: string
  context?: RequestContext
}

export interface OAuthCallbackInput {
  code?: string
  state?: string
  error?: string
  user?: string
  /** When the provider or client echoes one, it must match the value stored with state. */
  redirectUri?: string
  context?: RequestContext
}

export type OAuthCallbackResult =
  | { type: 'json'; body: { exchangeCode: string; provider: OAuthProviderId; state: string } }
  | { type: 'redirect'; location: string }

export interface OAuthProviderStatus {
  provider: OAuthProviderId
  enabled: boolean
  configured: boolean
}
