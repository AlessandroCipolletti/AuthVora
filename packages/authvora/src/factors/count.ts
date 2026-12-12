import type { ResolvedConfig } from '../config.js'
import { emailOtpUsable } from '../oauth/login-methods.js'
import type { AuthvoraStore } from '../storage/store.js'

export async function primaryFactorCount(
  store: AuthvoraStore,
  config: ResolvedConfig,
  userId: string,
  except?: { passkeyId?: string; oauthProvider?: string },
): Promise<number> {
  let count = 0
  const password = await store.db.get<{ id: string }>(
    'SELECT id FROM authvora_user_passwords WHERE user_id = ? AND active = 1',
    [userId],
  )
  if (password) count += 1
  const oauthOn = config.features.some((feature) => feature.startsWith('oauth-'))
  if (oauthOn) {
    const rows = await store.db.all<{ provider: string }>('SELECT provider FROM authvora_oauth_identities WHERE user_id = ?', [userId])
    for (const row of rows) {
      if (except?.oauthProvider && row.provider === except.oauthProvider) continue
      count += 1
    }
  }
  if (config.features.includes('passkeys')) {
    const rows = await store.db.all<{ id: string }>('SELECT id FROM authvora_webauthn_credentials WHERE user_id = ?', [userId])
    for (const row of rows) {
      if (except?.passkeyId && row.id === except.passkeyId) continue
      count += 1
    }
  }
  if (emailOtpUsable(config)) count += 1
  return count
}
