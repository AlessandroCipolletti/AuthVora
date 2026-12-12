import type { ResolvedConfig } from '../config.js'
import { AuthvoraError } from '../errors.js'
import { LOGIN_METHOD_FEATURE, type LoginMethod, type SecondFactor } from '../features/registry.js'
import { providerConfigured } from './settings.js'
import { isOAuthProviderId, OAUTH_PROVIDER_IDS, type OAuthProviderId, type OAuthProviderStatus } from './types.js'

export interface OAuthDiscovery {
  enabled: boolean
  configured: boolean
}

export interface LoginMethodsDiscovery {
  methods: LoginMethod[]
  secondFactors: readonly SecondFactor[]
  totpPolicy: ResolvedConfig['totpPolicy']
  oauth: Record<OAuthProviderId, OAuthDiscovery>
}

export function loginMethodsReport(config: ResolvedConfig): LoginMethodsDiscovery {
  const oauth = {} as Record<OAuthProviderId, OAuthDiscovery>
  for (const provider of OAUTH_PROVIDER_IDS) {
    const feature = LOGIN_METHOD_FEATURE[provider]
    const listed = config.loginMethods.includes(provider)
    const featureOn = config.features.includes(feature)
    oauth[provider] = {
      enabled: listed && featureOn,
      configured: providerConfigured(config.oauth, provider),
    }
  }
  const methods: LoginMethod[] = []
  if (config.loginMethods.includes('password')) methods.push('password')
  for (const provider of OAUTH_PROVIDER_IDS) {
    const row = oauth[provider]
    if (row.enabled && row.configured) methods.push(provider)
  }
  return {
    methods,
    secondFactors: [...config.secondFactors],
    totpPolicy: config.totpPolicy,
    oauth,
  }
}

export function oauthStatus(config: ResolvedConfig, provider: string): OAuthProviderStatus {
  if (!isOAuthProviderId(provider)) throw new AuthvoraError('NOT_FOUND', 'Not found.')
  const row = loginMethodsReport(config).oauth[provider]
  return { provider, enabled: row.enabled, configured: row.configured }
}

export function assertOAuthLogin(config: ResolvedConfig, provider: OAuthProviderId): void {
  const row = loginMethodsReport(config).oauth[provider]
  if (!row.enabled || !row.configured) {
    throw new AuthvoraError('LOGIN_METHOD_DISABLED', `Login method ${provider} is not enabled.`)
  }
}
