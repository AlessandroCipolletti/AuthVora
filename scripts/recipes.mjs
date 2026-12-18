import { generateKeyPairSync } from 'node:crypto'
import { once } from 'node:events'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { fileURLToPath } from 'node:url'
import { createAuthvoraHandler } from 'authvora/http'
import { createPkce, mcpAuthorizeUrl, readAuthorizationRedirect } from 'authvora/mcp'
import { createAuthvora, verifyWebhookSignature } from 'authvora/server'
import { createFakeMailer, createFakeOAuth, createFakeWebAuthn, totpCode } from 'authvora/testing'

const SECRET = 'recipe-jwt-secret-with-enough-entropy-01'
const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const APPLE_KEY = applePrivateKey()

function applePrivateKey() {
  const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' })
  const pem = privateKey.export({ type: 'pkcs8', format: 'pem' })
  if (typeof pem !== 'string') throw new Error('apple')
  return pem
}

function base(extra) {
  return {
    storage: { databaseUrl: 'sqlite::memory:' },
    autoMigrate: true,
    mode: 'test',
    featureEnv: null,
    loginMethods: ['password'],
    oauth: {},
    webauthn: {},
    mcp: {},
    totpPolicy: 'off',
    jwtSecret: SECRET,
    bcryptCost: 4,
    authMode: 'bearer',
    ...extra,
  }
}

async function passwordSignupLogin() {
  const auth = createAuthvora(base())
  try {
    const handler = createAuthvoraHandler({ authvora: auth })
    const signup = await handler(
      new Request('http://127.0.0.1/v1/signup', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          email: 'ada@example.com',
          password: 'Password1',
          acceptedTermsAndPrivacy: true,
        }),
      }),
    )
    if (signup.status !== 201) throw new Error('signup')
    const created = await signup.json()
    if (!created.accessToken || created.user.emailVerifiedAt !== null) throw new Error('signup')

    const login = await handler(
      new Request('http://127.0.0.1/v1/login', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ email: 'ada@example.com', password: 'Password1' }),
      }),
    )
    if (login.status !== 200) throw new Error('login')
    const session = await login.json()
    const verified = await auth.sessions.verifyAccess(session.accessToken)
    if (verified.user.id !== session.user.id) throw new Error('verify')
    const refreshed = await auth.sessions.refresh(session.refreshToken)
    if (refreshed.refreshToken === session.refreshToken) throw new Error('refresh')
    await auth.sessions.logout(refreshed.accessToken)
  } finally {
    await auth.close()
  }
}

async function verifyAndLogin() {
  const mailer = createFakeMailer()
  const auth = createAuthvora(
    base({
      features: ['email-verification'],
      hooks: { sendMail: (message) => mailer.sendMail(message) },
    }),
  )
  try {
    const handler = createAuthvoraHandler({ authvora: auth })
    const signup = await handler(
      new Request('http://127.0.0.1/v1/signup', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          email: 'ada@example.com',
          password: 'Password1',
          acceptedTermsAndPrivacy: true,
        }),
      }),
    )
    if (signup.status !== 201) throw new Error('signup')
    const created = await signup.json()
    if (created.user.emailVerifiedAt !== null) throw new Error('signup')
    const token = mailer.messages.find((message) => message.type === 'email_verification')?.data.token
    if (!token) throw new Error('mail')
    const confirm = await handler(
      new Request('http://127.0.0.1/v1/email/confirm', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ token }),
      }),
    )
    if (confirm.status !== 200) throw new Error('confirm')
    const confirmed = await confirm.json()
    if (typeof confirmed.user.emailVerifiedAt !== 'string') throw new Error('confirm')
    const login = await handler(
      new Request('http://127.0.0.1/v1/login', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ email: 'ada@example.com', password: 'Password1' }),
      }),
    )
    if (login.status !== 200) throw new Error('login')
    const session = await login.json()
    if (typeof session.user.emailVerifiedAt !== 'string') throw new Error('login')
  } finally {
    await auth.close()
  }
}

async function requestReset() {
  const mailer = createFakeMailer()
  const auth = createAuthvora(
    base({
      features: ['password-reset'],
      hooks: { sendMail: (message) => mailer.sendMail(message) },
    }),
  )
  try {
    const handler = createAuthvoraHandler({ authvora: auth })
    const signup = await handler(
      new Request('http://127.0.0.1/v1/signup', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          email: 'ada@example.com',
          password: 'Password1',
          acceptedTermsAndPrivacy: true,
        }),
      }),
    )
    if (signup.status !== 201) throw new Error('signup')
    const created = await signup.json()
    const requested = await handler(
      new Request('http://127.0.0.1/v1/password/request-reset', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ email: 'ada@example.com' }),
      }),
    )
    if (requested.status !== 200) throw new Error('request-reset')
    const unknown = await handler(
      new Request('http://127.0.0.1/v1/password/request-reset', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ email: 'missing@example.com' }),
      }),
    )
    if (unknown.status !== 200) throw new Error('request-reset')
    const knownBody = await requested.json()
    const unknownBody = await unknown.json()
    if (knownBody.message !== unknownBody.message) throw new Error('request-reset')
    const token = mailer.messages.find((message) => message.type === 'password_reset')?.data.token
    if (!token) throw new Error('mail')
    const reset = await handler(
      new Request('http://127.0.0.1/v1/password/reset', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ token, password: 'Password2' }),
      }),
    )
    if (reset.status !== 200) throw new Error('reset')
    const refresh = await handler(
      new Request('http://127.0.0.1/v1/refresh', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ refreshToken: created.refreshToken }),
      }),
    )
    if (refresh.status !== 401) throw new Error('revoke')
    const login = await handler(
      new Request('http://127.0.0.1/v1/login', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ email: 'ada@example.com', password: 'Password2' }),
      }),
    )
    if (login.status !== 200) throw new Error('login')
  } finally {
    await auth.close()
  }
}

async function loginMethods() {
  const auth = createAuthvora(
    base({
      features: ['oauth-google'],
      loginMethods: ['password', 'google'],
      oauth: {
        google: {
          clientId: 'google-client',
          clientSecret: 'google-secret',
          redirectUri: 'https://app.example/oauth/google/callback',
        },
      },
    }),
  )
  try {
    const report = auth.loginMethods.get()
    if (report.methods.join(',') !== 'password,google') throw new Error('discovery')
    if (report.oauth.google.configured !== true || report.oauth.facebook.enabled !== false) throw new Error('discovery')
    if (report.totpPolicy !== 'off') throw new Error('discovery')
    const handler = createAuthvoraHandler({ authvora: auth })
    const response = await handler(new Request('http://127.0.0.1/v1/login-methods'))
    if (response.status !== 200) throw new Error('discovery')
    const body = await response.json()
    if (body.methods.join(',') !== 'password,google') throw new Error('discovery')
  } finally {
    await auth.close()
  }
}

async function fakeOAuthLogin(provider) {
  const fake = createFakeOAuth()
  const profile = provider === 'github'
    ? { subject: `${provider}-subject-1`, email: 'ada@example.com', emailVerified: true, name: 'Ada Lovelace' }
    : { subject: `${provider}-subject-1`, email: 'ada@example.com', emailVerified: true, givenName: 'Ada', familyName: 'Lovelace' }
  fake.identify(provider, profile)
  const redirectUri = `https://app.example/oauth/${provider}/callback`
  const client = provider === 'apple'
    ? { clientId: 'apple.client', teamId: 'TEAMID123', keyId: 'KEYID12345', privateKey: APPLE_KEY, redirectUri }
    : { clientId: `${provider}-client`, clientSecret: `${provider}-secret`, redirectUri }
  const hosts = {
    google: 'https://accounts.google.com/',
    facebook: 'https://www.facebook.com/',
    github: 'https://github.com/',
    apple: 'https://appleid.apple.com/',
  }
  const auth = createAuthvora(
    base({
      features: [`oauth-${provider}`],
      loginMethods: [provider],
      oauth: {
        returnUrls: ['https://app.example/done'],
        [provider]: client,
        transport: fake.transport,
      },
    }),
  )
  try {
    const handler = createAuthvoraHandler({ authvora: auth })
    const started = await handler(
      new Request(`http://127.0.0.1/v1/oauth/${provider}/authorize?acceptedTermsAndPrivacy=true`),
    )
    if (started.status !== 302) throw new Error('authorize')
    const location = started.headers.get('location')
    if (!location || !location.startsWith(hosts[provider])) throw new Error('authorize')
    const state = new URL(location).searchParams.get('state')
    if (!state) throw new Error('authorize')
    const callback = await handler(
      new Request(`http://127.0.0.1/v1/oauth/${provider}/callback?code=auth-code&state=${encodeURIComponent(state)}`),
    )
    if (callback.status !== 200) throw new Error('callback')
    const pending = await callback.json()
    if (!pending.exchangeCode || pending.provider !== provider) throw new Error('callback')
    const exchanged = await handler(
      new Request(`http://127.0.0.1/v1/oauth/${provider}/exchange`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ code: pending.exchangeCode }),
      }),
    )
    if (exchanged.status !== 200) throw new Error('exchange')
    const session = await exchanged.json()
    if (session.user.email !== 'ada@example.com' || !session.accessToken) throw new Error('exchange')
    const verified = await auth.sessions.verifyAccess(session.accessToken)
    if (verified.user.id !== session.user.id) throw new Error('verify')
  } finally {
    await auth.close()
  }
}

async function passkeyLogin() {
  const origin = 'https://app.example'
  const fake = createFakeWebAuthn({ origin })
  const auth = createAuthvora(
    base({
      features: ['passkeys'],
      loginMethods: ['passkey'],
      webauthn: { rpId: 'app.example', origin },
    }),
  )
  try {
    const handler = createAuthvoraHandler({ authvora: auth })
    const begin = await handler(
      new Request('http://127.0.0.1/v1/passkeys/register/begin', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ email: 'ada@example.com', acceptedTermsAndPrivacy: true }),
      }),
    )
    if (begin.status !== 200) throw new Error('register-begin')
    const credential = fake.register(await begin.json())
    const finish = await handler(
      new Request('http://127.0.0.1/v1/passkeys/register/finish', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(credential),
      }),
    )
    if (finish.status !== 200) throw new Error('register-finish')
    const session = await finish.json()
    if (session.user.email !== 'ada@example.com' || !session.accessToken) throw new Error('register-finish')
    const started = await handler(
      new Request('http://127.0.0.1/v1/passkeys/authenticate/begin', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: '{}',
      }),
    )
    if (started.status !== 200) throw new Error('authenticate-begin')
    const signed = await handler(
      new Request('http://127.0.0.1/v1/passkeys/authenticate/finish', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(fake.authenticate(await started.json(), { credentialId: credential.id })),
      }),
    )
    if (signed.status !== 200) throw new Error('authenticate-finish')
    const next = await signed.json()
    if (next.user.id !== session.user.id) throw new Error('authenticate-finish')
  } finally {
    await auth.close()
  }
}

async function totpEnrollAndVerify() {
  const pepper = 'totp-pepper-totp-pepper-totp-pepper-01'
  const auth = createAuthvora(
    base({
      features: ['totp'],
      loginMethods: ['password'],
      secondFactors: ['totp'],
      totpPolicy: 'optional',
      totpPepper: pepper,
    }),
  )
  try {
    const handler = createAuthvoraHandler({ authvora: auth })
    const signup = await handler(
      new Request('http://127.0.0.1/v1/signup', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ email: 'ada@example.com', password: 'Password1', acceptedTermsAndPrivacy: true }),
      }),
    )
    if (signup.status !== 201) throw new Error('signup')
    const created = await signup.json()
    const enroll = await handler(
      new Request('http://127.0.0.1/v1/mfa/totp/enroll/begin', {
        method: 'POST',
        headers: { authorization: `Bearer ${created.accessToken}`, 'content-type': 'application/json' },
        body: '{}',
      }),
    )
    if (enroll.status !== 200) throw new Error('enroll')
    const started = await enroll.json()
    const confirmed = await handler(
      new Request('http://127.0.0.1/v1/mfa/totp/enroll/confirm', {
        method: 'POST',
        headers: { authorization: `Bearer ${created.accessToken}`, 'content-type': 'application/json' },
        body: JSON.stringify({ code: totpCode(started.secret, new Date()) }),
      }),
    )
    if (confirmed.status !== 200) throw new Error('confirm')
    const recovery = await confirmed.json()
    if (!Array.isArray(recovery.recoveryCodes) || recovery.recoveryCodes.length !== 8) throw new Error('confirm')
    const login = await handler(
      new Request('http://127.0.0.1/v1/login', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ email: 'ada@example.com', password: 'Password1' }),
      }),
    )
    if (login.status !== 401) throw new Error('mfa')
    const challenged = await login.json()
    if (challenged.code !== 'MFA_REQUIRED' || challenged.accessToken) throw new Error('mfa')
    const verified = await handler(
      new Request('http://127.0.0.1/v1/mfa/totp/verify', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ mfaToken: challenged.mfaToken, code: totpCode(started.secret, new Date()) }),
      }),
    )
    if (verified.status !== 200) throw new Error('verify')
    const session = await verified.json()
    if (!session.accessToken || session.user.id !== created.user.id) throw new Error('verify')
  } finally {
    await auth.close()
  }
}

async function emailOtpLogin() {
  const mailer = createFakeMailer()
  const auth = createAuthvora(
    base({
      features: ['email-otp'],
      loginMethods: ['password', 'email_otp'],
      hooks: { sendMail: (message) => mailer.sendMail(message) },
    }),
  )
  try {
    const handler = createAuthvoraHandler({ authvora: auth })
    const signup = await handler(
      new Request('http://127.0.0.1/v1/signup', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ email: 'ada@example.com', password: 'Password1', acceptedTermsAndPrivacy: true }),
      }),
    )
    if (signup.status !== 201) throw new Error('signup')
    const unknown = await handler(
      new Request('http://127.0.0.1/v1/login/email-otp/request', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ email: 'missing@example.com' }),
      }),
    )
    const known = await handler(
      new Request('http://127.0.0.1/v1/login/email-otp/request', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ email: 'ada@example.com' }),
      }),
    )
    if (unknown.status !== 200 || known.status !== 200) throw new Error('request')
    const hidden = await unknown.json()
    const sent = await known.json()
    if (hidden.message !== sent.message || mailer.messages.length !== 1) throw new Error('request')
    const code = mailer.messages[0].data.token
    if (!/^\d{6}$/.test(code)) throw new Error('code')
    const verified = await handler(
      new Request('http://127.0.0.1/v1/login/email-otp/verify', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ email: 'ada@example.com', code }),
      }),
    )
    if (verified.status !== 200) throw new Error('verify')
    const session = await verified.json()
    if (session.user.email !== 'ada@example.com' || !session.accessToken) throw new Error('verify')
  } finally {
    await auth.close()
  }
}

async function inviteMember() {
  const auth = createAuthvora(base({ features: ['tenancy'] }))
  try {
    const ada = await auth.users.signup({
      email: 'ada@example.com',
      password: 'Password1',
      acceptedTermsAndPrivacy: true,
      firstName: 'Ada',
    })
    if (!ada.tenantId || ada.role !== 'owner') throw new Error('personal')
    const invited = await auth.tenants.invite(ada.accessToken, ada.tenantId, { email: 'grace@example.com' })
    if (!invited.token || invited.token.length < 20) throw new Error('token')
    const grace = await auth.users.signup({
      email: 'grace@example.com',
      password: 'Password1',
      acceptedTermsAndPrivacy: true,
      inviteToken: invited.token,
    })
    if (grace.tenantId !== ada.tenantId || grace.role !== 'member') throw new Error('accept')
    const page = await auth.tenants.members(ada.accessToken, ada.tenantId)
    if (!page.members.some((member) => member.email === 'grace@example.com' && member.role === 'member')) throw new Error('member')
  } finally {
    await auth.close()
  }
}

async function apiKeyAndExport() {
  const auth = createAuthvora(base({ features: ['tenancy', 'tenant-api-keys', 'account-lifecycle'] }))
  try {
    const handler = createAuthvoraHandler({ authvora: auth, trustProxy: true })
    const signup = await handler(
      new Request('http://127.0.0.1/v1/signup', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'user-agent': 'RecipeAgent/1',
          'x-forwarded-for': '203.0.113.8',
        },
        body: JSON.stringify({
          email: 'ada@example.com',
          password: 'Password1',
          acceptedTermsAndPrivacy: true,
        }),
      }),
    )
    if (signup.status !== 201) throw new Error('signup')
    const created = await signup.json()
    const sessions = await handler(
      new Request('http://127.0.0.1/v1/sessions', {
        headers: { authorization: `Bearer ${created.accessToken}` },
      }),
    )
    if (sessions.status !== 200) throw new Error('sessions')
    const listed = await sessions.json()
    const current = listed.sessions.find((row) => row.id === created.sessionId)
    if (listed.currentSessionId !== created.sessionId || current?.ip !== '203.0.113.8' || current?.userAgent !== 'RecipeAgent/1') {
      throw new Error('sessions')
    }
    const rotated = await handler(
      new Request(`http://127.0.0.1/v1/tenants/${created.tenantId}/api-keys/rotate`, {
        method: 'POST',
        headers: { authorization: `Bearer ${created.accessToken}`, 'content-type': 'application/json' },
        body: '{}',
      }),
    )
    if (rotated.status !== 200) throw new Error('rotate')
    const key = await rotated.json()
    if (!key.apiKey?.startsWith('avk_') || key.prefix !== key.apiKey.slice(0, 12)) throw new Error('rotate')
    const verified = await auth.apiKeys.verify(key.apiKey)
    if (verified.tenantId !== created.tenantId || verified.founderUserId !== created.user.id) throw new Error('verify')
    let invalid = false
    try {
      await auth.apiKeys.verify(`avk_${'ab'.repeat(32)}`)
    } catch (error) {
      invalid = error?.code === 'INVALID_API_KEY'
    }
    if (!invalid) throw new Error('invalid')
    const meta = await handler(
      new Request(`http://127.0.0.1/v1/tenants/${created.tenantId}/api-keys`, {
        headers: { authorization: `Bearer ${created.accessToken}` },
      }),
    )
    const summary = await meta.json()
    if (summary.apiKey || summary.prefix !== key.prefix) throw new Error('meta')
    const exported = await handler(
      new Request('http://127.0.0.1/v1/me/export', {
        headers: { authorization: `Bearer ${created.accessToken}` },
      }),
    )
    if (exported.status !== 200) throw new Error('export')
    const dump = await exported.json()
    const encoded = JSON.stringify(dump)
    if (dump.user.email !== 'ada@example.com' || !Array.isArray(dump.sessions) || !Array.isArray(dump.identities)) throw new Error('export')
    if (encoded.includes(key.apiKey)) throw new Error('secret')
    await auth.users.softDelete(created.user.id)
    const login = await handler(
      new Request('http://127.0.0.1/v1/login', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ email: 'ada@example.com', password: 'Password1' }),
      }),
    )
    if (login.status !== 403) throw new Error('disabled')
  } finally {
    await auth.close()
  }
}

async function adminSearch() {
  const dir = mkdtempSync(path.join(tmpdir(), 'authvora-admin-'))
  const databaseUrl = `sqlite:${path.join(dir, 'auth.sqlite')}`
  const first = createAuthvora(base({ storage: { databaseUrl }, features: ['admin-users'] }))
  try {
    const ada = await first.users.signup({
      email: 'ada@example.com',
      password: 'Password1',
      acceptedTermsAndPrivacy: true,
      firstName: 'Ada',
      lastName: 'Lovelace',
    })
    const grace = await first.users.signup({
      email: 'grace@example.com',
      password: 'Password1',
      acceptedTermsAndPrivacy: true,
    })
    await first.close()
    const db = new DatabaseSync(path.join(dir, 'auth.sqlite'))
    db.prepare('UPDATE authvora_users SET is_admin = 1 WHERE email = ?').run('ada@example.com')
    db.close()
    const auth = createAuthvora(base({ storage: { databaseUrl }, features: ['admin-users'] }))
    try {
      const handler = createAuthvoraHandler({ authvora: auth })
      let forbidden = false
      try {
        await auth.admin.users.search(grace.accessToken, { q: 'ada' })
      } catch (error) {
        forbidden = error?.code === 'ADMIN_REQUIRED'
      }
      if (!forbidden) throw new Error('admin')
      const page = await handler(
        new Request('http://127.0.0.1/v1/admin/users?q=lovelace', {
          headers: { authorization: `Bearer ${ada.accessToken}` },
        }),
      )
      if (page.status !== 200) throw new Error('admin')
      const body = await page.json()
      if (body.users?.length !== 1 || body.users[0].email !== 'ada@example.com' || body.users[0].plan) throw new Error('admin')
      if (JSON.stringify(body).includes('stripe')) throw new Error('billing')
      const got = await auth.admin.users.get(ada.accessToken, grace.user.id)
      if (got.email !== 'grace@example.com' || got.isAdmin !== false) throw new Error('get')
    } finally {
      await auth.close()
    }
  } finally {
    await first.close()
    rmSync(dir, { recursive: true, force: true })
  }
}

async function lockoutAndRecover() {
  let now = Date.parse('2026-06-01T12:00:00.000Z')
  const auth = createAuthvora(
    base({
      features: ['login-abuse-protection'],
      loginAbuse: { maxFailures: 3, windowMinutes: 15 },
      now: () => new Date(now),
    }),
  )
  try {
    await auth.users.signup({
      email: 'ada@example.com',
      password: 'Password1',
      acceptedTermsAndPrivacy: true,
    })
    for (let attempt = 0; attempt < 3; attempt += 1) {
      let code = ''
      try {
        await auth.users.login({ email: 'ada@example.com', password: 'wrong-password' })
      } catch (error) {
        code = error?.code ?? ''
      }
      const expected = attempt < 2 ? 'INVALID_CREDENTIALS' : 'ACCOUNT_TEMPORARILY_LOCKED'
      if (code !== expected) throw new Error('lockout')
    }
    let locked = ''
    try {
      await auth.users.login({ email: 'ada@example.com', password: 'Password1' })
    } catch (error) {
      locked = error?.code ?? ''
    }
    if (locked !== 'ACCOUNT_TEMPORARILY_LOCKED') throw new Error('lockout')
    now += 15 * 60 * 1000
    const session = await auth.users.login({ email: 'ada@example.com', password: 'Password1' })
    if (!session.accessToken || session.user.email !== 'ada@example.com') throw new Error('recover')
  } finally {
    await auth.close()
  }
}

async function cookieCsrf() {
  const cookieAuth = createAuthvora(base({ authMode: 'cookie' }))
  try {
    const cookies = createAuthvoraHandler({ authvora: cookieAuth })
    const denied = await cookies(
      new Request('http://127.0.0.1/v1/signup', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          email: 'ada@example.com',
          password: 'Password1',
          acceptedTermsAndPrivacy: true,
        }),
      }),
    )
    const deniedBody = await denied.json()
    if (denied.status !== 403 || deniedBody.code !== 'CSRF_FAILED') throw new Error('csrf')
    const signup = await cookies(
      new Request('http://127.0.0.1/v1/signup', {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'x-authvora-csrf': '1' },
        body: JSON.stringify({
          email: 'ada@example.com',
          password: 'Password1',
          acceptedTermsAndPrivacy: true,
        }),
      }),
    )
    const created = await signup.json()
    if (signup.status !== 201 || created.accessToken || created.refreshToken || created.user.email !== 'ada@example.com') {
      throw new Error('csrf')
    }
  } finally {
    await cookieAuth.close()
  }

  const bearerAuth = createAuthvora(base({ authMode: 'bearer' }))
  try {
    await bearerAuth.users.signup({
      email: 'ada@example.com',
      password: 'Password1',
      acceptedTermsAndPrivacy: true,
    })
    const bearer = createAuthvoraHandler({ authvora: bearerAuth })
    const login = await bearer(
      new Request('http://127.0.0.1/v1/login', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ email: 'ada@example.com', password: 'Password1' }),
      }),
    )
    const session = await login.json()
    if (login.status !== 200 || !session.accessToken) throw new Error('bearer')
  } finally {
    await bearerAuth.close()
  }
}

async function mcpLoopback() {
  const auth = createAuthvora(
    base({
      features: ['mcp-oauth'],
      mcp: {
        scopes: 'docs:read',
        publicBaseUrl: 'http://127.0.0.1',
        loginUrl: 'http://127.0.0.1/login',
        redirectOrigins: [],
      },
    }),
  )
  try {
    const handler = createAuthvoraHandler({ authvora: auth })
    const signup = await handler(
      new Request('http://127.0.0.1/v1/signup', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          email: 'ada@example.com',
          password: 'Password1',
          acceptedTermsAndPrivacy: true,
        }),
      }),
    )
    const session = await signup.json()
    if (signup.status !== 201 || !session.accessToken) throw new Error('mcp')
    const registered = await handler(
      new Request('http://127.0.0.1/mcp/oauth/register', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ redirect_uris: ['http://127.0.0.1:7779/oauth/callback'] }),
      }),
    )
    const client = await registered.json()
    if (registered.status !== 201 || !client.client_id) throw new Error('mcp')
    const pkce = createPkce()
    const authorize = await handler(
      new Request(
        mcpAuthorizeUrl({
          issuer: 'http://127.0.0.1',
          clientId: client.client_id,
          redirectUri: 'http://127.0.0.1:7779/oauth/callback',
          codeChallenge: pkce.challenge,
          state: 'state-state-state-state',
          scope: 'docs:read',
        }),
        { headers: { authorization: `Bearer ${session.accessToken}` } },
      ),
    )
    const redirected = readAuthorizationRedirect(authorize.headers.get('location') ?? '')
    if (authorize.status !== 302 || !redirected.code || redirected.state !== 'state-state-state-state') throw new Error('mcp')
    const tokenResponse = await handler(
      new Request('http://127.0.0.1/mcp/oauth/token', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          grant_type: 'authorization_code',
          client_id: client.client_id,
          redirect_uri: 'http://127.0.0.1:7779/oauth/callback',
          code: redirected.code,
          code_verifier: pkce.verifier,
        }),
      }),
    )
    const token = await tokenResponse.json()
    if (tokenResponse.status !== 200 || !token.refresh_token) throw new Error('mcp')
    const refreshed = await auth.mcp.token({
      grant_type: 'refresh_token',
      client_id: client.client_id,
      refresh_token: token.refresh_token,
    })
    if (refreshed.refresh_token === token.refresh_token) throw new Error('mcp')
    const revoked = await handler(
      new Request('http://127.0.0.1/mcp/oauth/revoke', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ token: refreshed.refresh_token, client_id: client.client_id }),
      }),
    )
    if (revoked.status !== 200) throw new Error('mcp')
    let reused = false
    try {
      await auth.mcp.token({
        grant_type: 'refresh_token',
        client_id: client.client_id,
        refresh_token: refreshed.refresh_token,
      })
    } catch (error) {
      const code = error && typeof error === 'object' && 'code' in error ? String(error.code) : ''
      reused = code === 'MCP_GRANT_INVALID'
    }
    if (!reused) throw new Error('mcp')
  } finally {
    await auth.close()
  }
}

async function webhookDelivery() {
  const received = []
  const server = createServer((req, res) => {
    const chunks = []
    req.setEncoding('utf8')
    req.on('data', (chunk) => {
      chunks.push(chunk)
    })
    req.on('end', () => {
      received.push({
        body: chunks.join(''),
        event: req.headers['x-authvora-event'],
        timestamp: req.headers['x-authvora-timestamp'],
        signature: req.headers['x-authvora-signature'],
      })
      res.writeHead(200)
      res.end('ok')
    })
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  const address = server.address()
  const port = address && typeof address === 'object' ? address.port : 0
  const auth = createAuthvora(
    base({
      features: ['webhooks'],
      webhooks: { encryptionKey: 'webhook-encryption-key-with-entropy-01', allowLoopback: true },
    }),
  )
  try {
    const endpoint = await auth.webhooks.upsertEndpoint({
      url: `http://127.0.0.1:${port}/hook`,
      events: ['user.created'],
    })
    await auth.users.signup({
      email: 'ada@example.com',
      password: 'Password1',
      acceptedTermsAndPrivacy: true,
    })
    const report = await auth.webhooks.deliverDue()
    const item = received[0]
    if (report.delivered !== 1 || !item || item.event !== 'user.created') throw new Error('webhook')
    if (item.body.includes('Password1') || item.body.includes('awhsec_')) throw new Error('webhook')
    const signed = verifyWebhookSignature({
      secret: endpoint.secret,
      body: item.body,
      timestamp: item.timestamp,
      signature: item.signature,
    })
    const forged = verifyWebhookSignature({
      secret: endpoint.secret,
      body: item.body,
      timestamp: item.timestamp,
      signature: 'sha256=0000',
    })
    if (!signed || forged) throw new Error('webhook')
    const again = await auth.webhooks.deliverDue()
    if (again.delivered !== 0 || received.length !== 1) throw new Error('webhook')
  } finally {
    await auth.close()
    server.close()
    await once(server, 'close')
  }
}

async function importExisting() {
  const dir = path.join(repoRoot, 'packages/authvora/test/fixtures/import')
  const auth = createAuthvora(base({ features: ['oauth-google', 'tenancy'], loginMethods: ['password'] }))
  try {
    const users = JSON.parse(readFileSync(path.join(dir, 'users.json'), 'utf8'))
    const tenants = JSON.parse(readFileSync(path.join(dir, 'tenants.json'), 'utf8'))
    const members = JSON.parse(readFileSync(path.join(dir, 'members.json'), 'utf8'))
    const imported = await auth.import.users(users)
    if (imported.created !== 2 || imported.updated !== 0) throw new Error('import')
    const again = await auth.import.users(users)
    if (again.created !== 0 || again.updated !== 2) throw new Error('import')
    if ((await auth.import.tenants(tenants)).created !== 1) throw new Error('import')
    if ((await auth.import.members(members)).created !== 2) throw new Error('import')
    const userId = '11111111-1111-4111-8111-111111111111'
    if ((await auth.sessions.listForUser(userId)).length !== 0) throw new Error('import')
    const session = await auth.users.login({ email: 'ada.imported@example.com', password: 'Password1' })
    if (session.user.id !== userId) throw new Error('import')
  } finally {
    await auth.close()
  }
}

async function emailChange() {
  const mailer = createFakeMailer()
  const auth = createAuthvora(
    base({
      features: ['email-change'],
      hooks: { sendMail: (message) => mailer.sendMail(message) },
    }),
  )
  try {
    const handler = createAuthvoraHandler({ authvora: auth })
    const signup = await handler(
      new Request('http://127.0.0.1/v1/signup', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          email: 'ada@example.com',
          password: 'Password1',
          acceptedTermsAndPrivacy: true,
        }),
      }),
    )
    if (signup.status !== 201) throw new Error('signup')
    const created = await signup.json()
    const requested = await handler(
      new Request('http://127.0.0.1/v1/email/change', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${created.accessToken}`,
        },
        body: JSON.stringify({ email: 'ada.new@example.com', currentPassword: 'Password1' }),
      }),
    )
    if (requested.status !== 200) throw new Error('request')
    const token = mailer.messages.find((message) => message.type === 'email_change')?.data.token
    const notice = mailer.messages.find((message) => message.type === 'email_change_notice')
    if (!token || !notice || notice.data.token || notice.to !== 'ada@example.com') throw new Error('mail')
    const confirm = await handler(
      new Request('http://127.0.0.1/v1/email/change/confirm', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ token }),
      }),
    )
    if (confirm.status !== 200) throw new Error('confirm')
    const oldLogin = await handler(
      new Request('http://127.0.0.1/v1/login', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ email: 'ada@example.com', password: 'Password1' }),
      }),
    )
    if (oldLogin.status === 200) throw new Error('old')
    const login = await handler(
      new Request('http://127.0.0.1/v1/login', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ email: 'ada.new@example.com', password: 'Password1' }),
      }),
    )
    if (login.status !== 200) throw new Error('login')
  } finally {
    await auth.close()
  }
}

const scenarios = [
  ['password-signup-login', passwordSignupLogin],
  ['verify-and-login', verifyAndLogin],
  ['request-reset', requestReset],
  ['email-change', emailChange],
  ['login-methods', loginMethods],
  ['fake-google-login', () => fakeOAuthLogin('google')],
  ['fake-facebook-login', () => fakeOAuthLogin('facebook')],
  ['fake-github-login', () => fakeOAuthLogin('github')],
  ['fake-apple-login', () => fakeOAuthLogin('apple')],
  ['passkey-login', passkeyLogin],
  ['totp-enroll-and-verify', totpEnrollAndVerify],
  ['email-otp-login', emailOtpLogin],
  ['invite-member', inviteMember],
  ['api-key-and-export', apiKeyAndExport],
  ['admin-search', adminSearch],
  ['lockout-and-recover', lockoutAndRecover],
  ['cookie-csrf', cookieCsrf],
  ['mcp-loopback', mcpLoopback],
  ['webhook-delivery', webhookDelivery],
  ['import-existing', importExisting],
]

for (const [name, run] of scenarios) {
  try {
    await run()
    console.log(`${name} ok`)
  } catch (error) {
    const code = error && typeof error === 'object' && 'code' in error ? String(error.code) : ''
    console.error(`${name} failed${code ? ` (${code})` : ''}`)
    process.exitCode = 1
  }
}
