import type { AuthvoraMail } from '../identity/types.js'
import { createAuthvora, type Authvora } from '../server/authvora.js'
import { createFakeOAuth, type FakeOAuth } from './fake-oauth.js'
import { createFakeWebAuthn, type FakeWebAuthn } from './fake-webauthn.js'
import { totpCode } from '../totp/crypto.js'

export { createFakeOAuth } from './fake-oauth.js'
export type { FakeOAuth, FakeOAuthProfile } from './fake-oauth.js'
export { createFakeWebAuthn } from './fake-webauthn.js'
export type { FakeCeremonyOverrides, FakeWebAuthn, FakeWebAuthnOptions } from './fake-webauthn.js'
export { totpCode } from '../totp/crypto.js'

const TEST_SECRET = 'test-secret-test-secret-test-secret'

export interface AuthvoraTestContext {
  readonly authvora: Authvora
  readonly mailer: FakeMailer
  readonly oauth: FakeOAuth
  readonly webauthn: FakeWebAuthn
  readonly totpCode: typeof totpCode
}

/** In-memory AuthVora plus the fakes. `mode` is `test` and `autoMigrate` is true. */
export function createTestContext(): AuthvoraTestContext {
  const mailer = createFakeMailer()
  const oauth = createFakeOAuth()
  const webauthn = createFakeWebAuthn()
  const authvora = createAuthvora({
    storage: { databaseUrl: 'sqlite::memory:' },
    mode: 'test',
    autoMigrate: true,
    featureEnv: null,
    features: [],
    loginMethods: ['password'],
    secondFactors: [],
    jwtSecret: TEST_SECRET,
    bcryptCost: 4,
    oauth: { transport: oauth.transport },
    hooks: { sendMail: (message) => mailer.sendMail(message) },
  })
  return { authvora, mailer, oauth, webauthn, totpCode }
}

export interface CookieJar {
  /** `Cookie` header value, or an empty string when nothing is stored. */
  header(): string
  /** Keeps `Set-Cookie` pairs. `Max-Age=0` drops that name. */
  store(response: Response): void
}

export function createCookieJar(): CookieJar {
  const cookies = new Map<string, string>()
  return {
    header() {
      return [...cookies.entries()].map(([name, value]) => `${name}=${value}`).join('; ')
    },
    store(response) {
      const lines = typeof response.headers.getSetCookie === 'function' ? response.headers.getSetCookie() : []
      for (const line of lines) {
        const pair = line.split(';')[0] ?? ''
        const eq = pair.indexOf('=')
        if (eq <= 0) continue
        const name = pair.slice(0, eq).trim()
        if (!name) continue
        if (/;\s*max-age=0\b/i.test(line)) {
          cookies.delete(name)
          continue
        }
        cookies.set(name, pair.slice(eq + 1).trim())
      }
    },
  }
}

export interface FakeMailer {
  readonly messages: AuthvoraMail[]
  sendMail: (message: AuthvoraMail) => void
}

export function createFakeMailer(): FakeMailer {
  const messages: AuthvoraMail[] = []
  return {
    messages,
    sendMail(message) {
      messages.push({
        type: message.type,
        to: message.to,
        locale: message.locale ?? null,
        data: {
          firstName: message.data?.firstName ?? null,
          lastName: message.data?.lastName ?? null,
          token: message.data?.token,
          expiresAt: message.data?.expiresAt,
          newEmail: message.data?.newEmail,
          tenantName: message.data?.tenantName,
        },
      })
    },
  }
}
