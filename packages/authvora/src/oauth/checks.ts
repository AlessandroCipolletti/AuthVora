import type { ResolvedConfig } from '../config.js'
import { LOGIN_METHOD_FEATURE } from '../features/registry.js'
import { insecureUrls, providerConfigured } from './settings.js'
import { OAUTH_PROVIDER_IDS, type OAuthProviderId } from './types.js'

export interface OAuthConfigCheck {
  id: string
  ok: boolean
  severity: 'error' | 'warning'
  code: string
  detail: string
}

const MISSING: Record<OAuthProviderId, string> = {
  google: 'Google client id, client secret, or redirect URI is missing.',
  facebook: 'Facebook client id, client secret, or redirect URI is missing.',
  github: 'GitHub client id, client secret, or redirect URI is missing.',
  apple: 'Apple client id, team id, key id, private key, or redirect URI is missing or the private key cannot be read.',
}

export function oauthConfigChecks(config: ResolvedConfig): OAuthConfigCheck[] {
  const checks: OAuthConfigCheck[] = []
  for (const provider of OAUTH_PROVIDER_IDS) {
    const feature = LOGIN_METHOD_FEATURE[provider]
    const listed = config.loginMethods.includes(provider)
    const enabled = config.features.includes(feature)
    const configured = providerConfigured(config.oauth, provider)
    if (listed && !configured) {
      checks.push({
        id: `oauth-${provider}`,
        ok: false,
        severity: 'error',
        code: 'OAUTH_CREDENTIALS_MISSING',
        detail: MISSING[provider],
      })
    } else if (listed && configured) {
      checks.push({
        id: `oauth-${provider}`,
        ok: true,
        severity: 'error',
        code: 'OAUTH_READY',
        detail: `${provider} is listed and configured.`,
      })
    }
    if (enabled && !listed) {
      checks.push({
        id: `oauth-${provider}-unlisted`,
        ok: false,
        severity: 'warning',
        code: 'OAUTH_METHOD_UNLISTED',
        detail: `Feature ${feature} is enabled and ${provider} is not in AUTHVORA_LOGIN_METHODS.`,
      })
    }
  }
  if (config.mode === 'production' && !config.oauth.github.requireVerifiedEmail && (config.loginMethods.includes('github') || config.features.includes('oauth-github'))) {
    checks.push({
      id: 'github-verified-email',
      ok: false,
      severity: 'warning',
      code: 'GITHUB_UNVERIFIED_EMAIL',
      detail: 'GitHub is accepting unverified email addresses. Turn oauth.github.requireVerifiedEmail back on before production.',
    })
  }
  if (config.mode === 'production' && insecureUrls(config.oauth).length > 0) {
    checks.push({
      id: 'oauth-insecure-url',
      ok: false,
      severity: 'warning',
      code: 'OAUTH_INSECURE_REDIRECT',
      detail: 'An OAuth redirect or return URL uses http. Production callbacks should use https.',
    })
  }
  return checks
}
