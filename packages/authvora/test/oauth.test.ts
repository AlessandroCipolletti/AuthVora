import assert from 'node:assert/strict'
import { generateKeyPairSync } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import test from 'node:test'
import { createAuthvoraHandler } from 'authvora/http'
import { createAuthvora, AuthvoraError, type AuthvoraConfigInput, type AuthvoraEvent, type OAuthSettingsInput } from 'authvora/server'
import { createFakeOAuth } from 'authvora/testing'
import { type AuthHandler, present, defined } from './support.ts'

for (const key of Object.keys(process.env)) {
  if (/^AUTHVORA_(GOOGLE|FACEBOOK|GITHUB|APPLE|OAUTH|TOTP|WEBAUTHN|EMAIL_OTP|PUBLIC|LOG|MCP)_/.test(key)) delete process.env[key]
}

const SECRET = 'test-secret-test-secret-test-secret'
const STRONG = 'production-jwt-secret-with-entropy-01'
const RETURN_URL = 'https://app.example/done'
const REDIRECT = {
  google: 'https://app.example/oauth/google/callback',
  facebook: 'https://app.example/oauth/facebook/callback',
  github: 'https://app.example/oauth/github/callback',
  apple: 'https://app.example/oauth/apple/callback',
}

const applePem = exportPem()

function exportPem() {
  const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' })
  const pem = privateKey.export({ type: 'pkcs8', format: 'pem' })
  if (typeof pem !== 'string') throw new Error('Expected a PEM private key.')
  return pem
}

function clock() {
  let current = Date.now()
  return {
    now: () => new Date(current),
    advance(ms: number) {
      current += ms
    },
  }
}

function clients(extra: Partial<OAuthSettingsInput> = {}): OAuthSettingsInput {
  return {
    returnUrls: [RETURN_URL],
    google: {
      clientId: 'google-client',
      clientSecret: 'google-secret-marker',
      redirectUri: REDIRECT.google,
    },
    facebook: {
      clientId: 'facebook-client',
      clientSecret: 'facebook-secret-marker',
      redirectUri: REDIRECT.facebook,
    },
    github: {
      clientId: 'github-client',
      clientSecret: 'github-secret-marker',
      redirectUri: REDIRECT.github,
      requireVerifiedEmail: true,
    },
    apple: {
      clientId: 'apple.client',
      teamId: 'TEAMID123',
      keyId: 'KEYID12345',
      privateKey: applePem,
      redirectUri: REDIRECT.apple,
    },
    ...extra,
  }
}

function open(overrides: Partial<AuthvoraConfigInput> = {}) {
  const events: AuthvoraEvent[] = []
  const auth = createAuthvora({
    storage: { databaseUrl: 'sqlite::memory:' },
    autoMigrate: true,
    mode: 'test',
    featureEnv: null,
    loginMethods: ['password'],
    secondFactors: [],
    jwtSecret: SECRET,
    bcryptCost: 4,
    authMode: 'bearer',
    requireAcceptedTerms: true,
    oauth: {},
    hooks: { onEvent: (event) => {
        events.push(event)
      } },
    ...overrides,
  } as AuthvoraConfigInput)
  return { auth, events, handler: createAuthvoraHandler({ authvora: auth }) }
}

function claimsOf(token: string) {
  return JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString())
}

async function bodyOf(response: Response) {
  return response.json()
}

async function authorize(handler: AuthHandler, provider: string, query = '', headers: Record<string, string> = {}) {
  return handler(new Request(`http://127.0.0.1/v1/oauth/${provider}/authorize${query}`, { headers }))
}

function startedFrom(response: Response): { url: URL; state: string } {
  assert.equal(response.status, 302)
  const location = response.headers.get('location')
  if (typeof location !== 'string') assert.fail('expected a redirect')
  const url = new URL(location)
  const state = url.searchParams.get('state')
  if (typeof state !== 'string') assert.fail('expected oauth state')
  return { url, state }
}

async function callbackGet(handler: AuthHandler, provider: string, state: string, extra = '') {
  return handler(
    new Request(
      `http://127.0.0.1/v1/oauth/${provider}/callback?code=auth-code&state=${encodeURIComponent(state)}${extra}`,
    ),
  )
}

async function exchange(handler: AuthHandler, provider: string, code: string, headers: Record<string, string> = {}) {
  return handler(
    new Request(`http://127.0.0.1/v1/oauth/${provider}/exchange`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...headers },
      body: JSON.stringify({ code }),
    }),
  )
}

async function loginJson(handler: AuthHandler, provider: string, query = '') {
  const started = startedFrom(await authorize(handler, provider, query))
  const callback = await callbackGet(handler, provider, started.state)
  assert.equal(callback.status, 200)
  const pending = await bodyOf(callback)
  assert.equal(pending.provider, provider)
  assert.equal(pending.state, started.state)
  assert.equal(typeof pending.exchangeCode, 'string')
  const sessionResponse = await exchange(handler, provider, pending.exchangeCode)
  assert.equal(sessionResponse.status, 200)
  return { started, pending, session: await bodyOf(sessionResponse) }
}

test('login methods stay public and omit unimplemented methods', async () => {
  const previous = process.env.AUTHVORA_LOGIN_METHODS
  delete process.env.AUTHVORA_LOGIN_METHODS
  const bare = createAuthvora({
    storage: { databaseUrl: 'sqlite::memory:' },
    featureEnv: null,
    mode: 'test',
    jwtSecret: SECRET,
    bcryptCost: 4,
    oauth: {},
  })
  try {
    const report = bare.loginMethods.get()
    assert.deepEqual(report.methods, ['password'])
    assert.deepEqual(report.secondFactors, [])
    assert.equal(report.totpPolicy, 'off')
    assert.equal(report.oauth.google.enabled, false)
    assert.equal(report.oauth.google.configured, false)
    assert.equal(report.oauth.apple.configured, false)
  } finally {
    if (previous === undefined) delete process.env.AUTHVORA_LOGIN_METHODS
    else process.env.AUTHVORA_LOGIN_METHODS = previous
    await bare.close()
  }

  const fake = createFakeOAuth()
  const { auth, handler } = open({
    features: ['oauth-google', 'passkeys', 'email-otp', 'totp'],
    loginMethods: ['password', 'google', 'passkey', 'email_otp'],
    secondFactors: ['totp'],
    totpPolicy: 'optional',
    oauth: { ...clients({ transport: fake.transport }) },
  })
  try {
    const report = auth.loginMethods.get()
    assert.deepEqual(report.methods, ['password', 'google'])
    assert.equal(report.methods.includes('passkey'), false)
    assert.equal(report.methods.includes('email_otp'), false)
    assert.deepEqual(report.secondFactors, ['totp'])
    assert.equal(report.totpPolicy, 'optional')
    assert.deepEqual(report.oauth.google, { enabled: true, configured: true })
    assert.deepEqual(report.oauth.facebook, { enabled: false, configured: true })
    const http = await handler(new Request('http://127.0.0.1/v1/login-methods'))
    assert.equal(http.status, 200)
    assert.deepEqual(await bodyOf(http), report)
    const status = await handler(new Request('http://127.0.0.1/v1/oauth/google/status'))
    assert.equal(status.status, 200)
    assert.deepEqual(await bodyOf(status), { provider: 'google', enabled: true, configured: true })
    const missing = await handler(new Request('http://127.0.0.1/v1/oauth/discord/status'))
    assert.equal(missing.status, 404)
    const posted = await authorize(handler, 'google')
    assert.equal(posted.status, 302)
    const denied = await handler(
      new Request('http://127.0.0.1/v1/oauth/google/authorize', { method: 'POST', body: '{}' }),
    )
    assert.equal(denied.status, 405)
  } finally {
    await auth.close()
  }
})

test('google login stores provider and subject and does not retarget email', async () => {
  const fake = createFakeOAuth()
  fake.identify('google', {
    subject: 'google-sub-1',
    email: 'Ada@Example.com',
    emailVerified: true,
    givenName: 'Ada',
    familyName: 'Lovelace',
  })
  const dir = mkdtempSync(path.join(tmpdir(), 'authvora-oauth-'))
  const databaseUrl = `sqlite:${path.join(dir, 'auth.sqlite')}`
  const { auth, events, handler } = open({
    storage: { databaseUrl },
    features: ['oauth-google'],
    loginMethods: ['password', 'google'],
    oauth: clients({ transport: fake.transport }),
  })
  try {
    const started = startedFrom(
      await authorize(
        handler,
        'google',
        `?acceptedTermsAndPrivacy=true&redirect_uri=${encodeURIComponent(REDIRECT.google)}&returnUrl=${encodeURIComponent(RETURN_URL)}`,
      ),
    )
    assert.equal(started.url.origin, 'https://accounts.google.com')
    assert.equal(started.url.searchParams.get('code_challenge_method'), 'S256')
    assert.match(started.url.searchParams.get('code_challenge') ?? '', /^[A-Za-z0-9_-]+$/)
    assert.equal(started.url.searchParams.get('scope'), 'openid email profile')
    assert.equal(typeof started.url.searchParams.get('nonce'), 'string')
    const callback = await callbackGet(handler, 'google', started.state)
    assert.equal(callback.status, 302)
    const back = new URL(present(callback.headers.get('location')))
    assert.equal(`${back.origin}${back.pathname}`, RETURN_URL)
    assert.equal(back.searchParams.get('state'), started.state)
    assert.equal(back.searchParams.get('accessToken'), null)
    assert.equal(back.searchParams.get('refreshToken'), null)
    const code = back.searchParams.get('code')
    assert.equal(typeof code, 'string')
    const sessionResponse = await exchange(handler, 'google', present(code))
    assert.equal(sessionResponse.status, 200)
    const session = await bodyOf(sessionResponse)
    assert.equal(session.user.email, 'ada@example.com')
    assert.equal(session.user.firstName, 'Ada')
    assert.equal(typeof session.user.emailVerifiedAt, 'string')
    assert.deepEqual(claimsOf(session.accessToken).amr, ['oauth', 'google'])
    assert.deepEqual(events.map((event) => event.event), ['user.created', 'oauth.linked', 'session.created'])
    assert.equal(events[1].provider, 'google')
    assert.equal(JSON.stringify(events).includes('google-sub-1'), false)
    assert.equal(JSON.stringify(events).includes('google-secret-marker'), false)

    fake.identify('google', {
      subject: 'google-sub-1',
      email: 'other@example.com',
      emailVerified: true,
      givenName: 'Grace',
    })
    const again = await loginJson(handler, 'google', '?acceptedTermsAndPrivacy=true')
    assert.equal(again.session.user.id, session.user.id)
    assert.equal(again.session.user.email, 'ada@example.com')
    assert.equal(again.session.user.firstName, 'Ada')
    assert.equal(events.filter((event) => event.event === 'oauth.linked').length, 1)
    assert.equal(events.filter((event) => event.event === 'user.created').length, 1)
  } finally {
    await auth.close()
    const db = new DatabaseSync(databaseUrl.slice('sqlite:'.length))
    try {
      const user = db.prepare('SELECT email FROM authvora_users').get()
      const identity = db.prepare('SELECT provider, subject, email FROM authvora_oauth_identities').get()
      assert.equal(defined(user).email, 'ada@example.com')
      assert.equal(defined(identity).provider, 'google')
      assert.equal(defined(identity).subject, 'google-sub-1')
      assert.equal(defined(identity).email, 'other@example.com')
    } finally {
      db.close()
      rmSync(dir, { recursive: true, force: true })
    }
  }
})

test('oauth rejects collisions, bad redirects, replay, and a disabled method', async () => {
  const fake = createFakeOAuth()
  fake.identify('google', { subject: 'google-sub-2', email: 'ada@example.com', emailVerified: true })
  const time = clock()
  const { auth, handler } = open({
    features: ['oauth-google', 'oauth-facebook'],
    loginMethods: ['password', 'google', 'facebook'],
    now: time.now,
    oauth: clients({ transport: fake.transport }),
  })
  try {
    await auth.users.signup({
      email: 'ada@example.com',
      password: 'Password1',
      acceptedTermsAndPrivacy: true,
    })
    const collision = startedFrom(await authorize(handler, 'google', '?acceptedTermsAndPrivacy=true'))
    const collided = await callbackGet(handler, 'google', collision.state)
    assert.equal(collided.status, 409)
    assert.equal((await bodyOf(collided)).code, 'OAUTH_EMAIL_IN_USE')

    const openRedirect = await authorize(handler, 'google', '?returnUrl=https://evil.example/phish&acceptedTermsAndPrivacy=true')
    assert.equal(openRedirect.status, 400)
    assert.equal(openRedirect.headers.get('location'), null)
    assert.equal((await bodyOf(openRedirect)).code, 'OPEN_REDIRECT')

    const mismatch = await authorize(
      handler,
      'google',
      `?redirect_uri=${encodeURIComponent('https://evil.example/cb')}&acceptedTermsAndPrivacy=true`,
    )
    assert.equal(mismatch.status, 400)
    assert.equal((await bodyOf(mismatch)).code, 'OAUTH_REDIRECT_MISMATCH')

    const missing = await callbackGet(handler, 'google', 'a'.repeat(32))
    assert.equal(missing.status, 400)
    assert.equal((await bodyOf(missing)).code, 'OAUTH_STATE_INVALID')

    const legal = startedFrom(await authorize(handler, 'google', `?returnUrl=${encodeURIComponent(RETURN_URL)}`))
    const legalResponse = await callbackGet(handler, 'google', legal.state)
    assert.equal(legalResponse.status, 302)
    const legalUrl = new URL(present(legalResponse.headers.get('location')))
    assert.equal(`${legalUrl.origin}${legalUrl.pathname}`, RETURN_URL)
    assert.equal(legalUrl.searchParams.get('error'), 'LEGAL_ACCEPTANCE_REQUIRED')
    assert.equal(legalUrl.searchParams.get('state'), legal.state)
    assert.equal(legalUrl.searchParams.get('code'), null)
    assert.equal(legalUrl.searchParams.get('accessToken'), null)
    assert.equal((await legalResponse.text()).includes(RETURN_URL), false)

    fake.identify('google', { subject: 'google-fresh', email: 'fresh@example.com', emailVerified: true })
    const replayStart = startedFrom(await authorize(handler, 'google', '?acceptedTermsAndPrivacy=true'))
    const first = await callbackGet(handler, 'google', replayStart.state)
    assert.equal(first.status, 200)
    const pending = await bodyOf(first)
    const second = await callbackGet(handler, 'google', replayStart.state)
    assert.equal(second.status, 400)
    assert.equal((await bodyOf(second)).code, 'OAUTH_STATE_INVALID')
    const sessionResponse = await exchange(handler, 'google', pending.exchangeCode)
    assert.equal(sessionResponse.status, 200)
    const reused = await exchange(handler, 'google', pending.exchangeCode)
    assert.equal(reused.status, 400)
    assert.equal((await bodyOf(reused)).code, 'OAUTH_CODE_REUSED')

    const deniedStart = startedFrom(await authorize(handler, 'google', '?acceptedTermsAndPrivacy=true'))
    const denied = await handler(
      new Request(
        `http://127.0.0.1/v1/oauth/google/callback?error=access_denied&state=${encodeURIComponent(deniedStart.state)}`,
      ),
    )
    assert.equal(denied.status, 400)
    assert.equal((await bodyOf(denied)).code, 'OAUTH_DENIED')

    const mixed = startedFrom(await authorize(handler, 'google', '?acceptedTermsAndPrivacy=true'))
    const crossed = await callbackGet(handler, 'facebook', mixed.state)
    assert.equal(crossed.status, 400)
    assert.equal((await bodyOf(crossed)).code, 'OAUTH_STATE_INVALID')

    fake.audience('google', 'wrong-audience')
    const badAudience = startedFrom(await authorize(handler, 'google', '?acceptedTermsAndPrivacy=true'))
    const badToken = await callbackGet(handler, 'google', badAudience.state)
    assert.equal(badToken.status, 401)
    assert.equal((await bodyOf(badToken)).code, 'OAUTH_TOKEN_INVALID')

    const expiredStart = startedFrom(await authorize(handler, 'google', '?acceptedTermsAndPrivacy=true'))
    time.advance(10 * 60 * 1000 + 1)
    const expired = await callbackGet(handler, 'google', expiredStart.state)
    assert.equal(expired.status, 400)
    assert.equal((await bodyOf(expired)).code, 'OAUTH_STATE_INVALID')

    fake.identify('google', { subject: 'google-ttl', email: 'ttl@example.com', emailVerified: true })
    const ttlStart = startedFrom(await authorize(handler, 'google', '?acceptedTermsAndPrivacy=true'))
    const ttlCallback = await callbackGet(handler, 'google', ttlStart.state)
    assert.equal(ttlCallback.status, 200)
    const held = (await bodyOf(ttlCallback)).exchangeCode
    time.advance(61_000)
    const late = await exchange(handler, 'google', held)
    assert.equal(late.status, 400)
    assert.equal((await bodyOf(late)).code, 'OAUTH_CODE_INVALID')
  } finally {
    await auth.close()
  }

  const disabled = open({
    features: ['oauth-google'],
    loginMethods: ['password'],
    oauth: clients({ transport: fake.transport }),
  })
  try {
    const response = await authorize(disabled.handler, 'google', '?acceptedTermsAndPrivacy=true')
    assert.equal(response.status, 403)
    assert.equal((await bodyOf(response)).code, 'LOGIN_METHOD_DISABLED')
  } finally {
    await disabled.auth.close()
  }
})

test('oauth rejects bad state, redirect mismatch, and a replayed exchange', async () => {
  const fake = createFakeOAuth()
  fake.identify('google', { subject: 'neg-sub', email: 'neg@example.com', emailVerified: true })
  const { auth, events, handler } = open({
    features: ['oauth-google', 'oauth-facebook'],
    loginMethods: ['google', 'facebook'],
    oauth: clients({ transport: fake.transport }),
  })
  const sessions = () => events.filter((event) => event.event === 'session.created').length
  try {
    const missing = await handler(new Request('http://127.0.0.1/v1/oauth/google/callback?code=auth-code'))
    assert.equal(missing.status, 400)
    assert.equal((await bodyOf(missing)).code, 'OAUTH_STATE_INVALID')
    assert.equal(missing.headers.get('location'), null)
    const bare = await handler(new Request('http://127.0.0.1/v1/oauth/google/callback'))
    assert.equal(bare.status, 400)
    assert.equal((await bodyOf(bare)).code, 'OAUTH_STATE_INVALID')
    for (const state of ['', 'short', 'bad state value!!!!!', `${'a'.repeat(32)}.`, 'a'.repeat(201), 'a'.repeat(32)]) {
      const response = await callbackGet(handler, 'google', state)
      assert.equal(response.status, 400)
      assert.equal((await bodyOf(response)).code, 'OAUTH_STATE_INVALID')
      assert.equal(response.headers.get('location'), null)
    }

    const redirects = [
      'https://evil.example/cb',
      `${REDIRECT.google}/`,
      REDIRECT.google.replace('https://', 'http://'),
      'https://app.example.evil/oauth/google/callback',
      `${REDIRECT.google}.evil`,
      'https://evil.example@app.example/oauth/google/callback',
    ]
    for (const uri of redirects) {
      const response = await authorize(
        handler,
        'google',
        `?redirect_uri=${encodeURIComponent(uri)}&acceptedTermsAndPrivacy=true`,
      )
      assert.equal(response.status, 400, uri)
      assert.equal((await bodyOf(response)).code, 'OAUTH_REDIRECT_MISMATCH')
      assert.equal(response.headers.get('location'), null)
    }
    for (const value of [`${RETURN_URL}/`, `${RETURN_URL}.evil`, `${RETURN_URL}/next`, 'https://evil.example@app.example/done']) {
      const response = await authorize(
        handler,
        'google',
        `?returnUrl=${encodeURIComponent(value)}&acceptedTermsAndPrivacy=true`,
      )
      assert.equal(response.status, 400, value)
      assert.equal((await bodyOf(response)).code, 'OPEN_REDIRECT')
      assert.equal(response.headers.get('location'), null)
    }

    const echoed = startedFrom(
      await authorize(handler, 'google', `?acceptedTermsAndPrivacy=true&returnUrl=${encodeURIComponent(RETURN_URL)}`),
    )
    const echoedResponse = await callbackGet(
      handler,
      'google',
      echoed.state,
      `&redirect_uri=${encodeURIComponent('https://evil.example/cb')}`,
    )
    assert.equal(echoedResponse.status, 302)
    const echoedUrl = new URL(present(echoedResponse.headers.get('location')))
    assert.equal(`${echoedUrl.origin}${echoedUrl.pathname}`, RETURN_URL)
    assert.equal(echoedUrl.searchParams.get('error'), 'OAUTH_REDIRECT_MISMATCH')
    assert.equal(echoedUrl.searchParams.get('code'), null)
    assert.equal(present(echoedResponse.headers.get('location')).includes('evil.example'), false)

    const started = startedFrom(await authorize(handler, 'google', '?acceptedTermsAndPrivacy=true'))
    const callback = await callbackGet(
      handler,
      'google',
      started.state,
      `&redirect_uri=${encodeURIComponent(REDIRECT.google)}`,
    )
    assert.equal(callback.status, 200)
    const pending = await bodyOf(callback)
    const replayedState = await callbackGet(handler, 'google', started.state)
    assert.equal(replayedState.status, 400)
    assert.equal((await bodyOf(replayedState)).code, 'OAUTH_STATE_INVALID')
    const sessionResponse = await exchange(handler, 'google', pending.exchangeCode)
    assert.equal(sessionResponse.status, 200)
    const reused = await exchange(handler, 'google', pending.exchangeCode)
    assert.equal(reused.status, 400)
    assert.equal((await bodyOf(reused)).code, 'OAUTH_CODE_REUSED')
    const padded = await exchange(handler, 'google', `  ${pending.exchangeCode}  `)
    assert.equal(padded.status, 400)
    assert.equal((await bodyOf(padded)).code, 'OAUTH_CODE_REUSED')
    assert.equal(sessions(), 1)

    fake.identify('google', { subject: 'neg-sub-2', email: 'neg2@example.com', emailVerified: true })
    const second = startedFrom(await authorize(handler, 'google', '?acceptedTermsAndPrivacy=true'))
    const secondCallback = await callbackGet(handler, 'google', second.state)
    assert.equal(secondCallback.status, 200)
    const secondPending = await bodyOf(secondCallback)
    const crossed = await exchange(handler, 'facebook', secondPending.exchangeCode)
    assert.equal(crossed.status, 400)
    assert.equal((await bodyOf(crossed)).code, 'OAUTH_CODE_INVALID')
    assert.equal(sessions(), 1)
    const crossedSession = await exchange(handler, 'google', secondPending.exchangeCode)
    assert.equal(crossedSession.status, 200)
    const crossedReplay = await exchange(handler, 'google', secondPending.exchangeCode)
    assert.equal(crossedReplay.status, 400)
    assert.equal((await bodyOf(crossedReplay)).code, 'OAUTH_CODE_REUSED')
    assert.equal(sessions(), 2)
  } finally {
    await auth.close()
  }
})

test('oauth rejects a bad issuer and accepts the legacy Google issuer', async () => {
  const fake = createFakeOAuth()
  fake.identify('google', { subject: 'bad-iss', email: 'bad-iss@example.com', emailVerified: true })
  const { auth, handler } = open({
    features: ['oauth-google', 'oauth-apple'],
    loginMethods: ['google', 'apple'],
    oauth: clients({ transport: fake.transport }),
  })
  try {
    fake.issuer('google', 'https://accounts.evil')
    const bad = startedFrom(await authorize(handler, 'google', '?acceptedTermsAndPrivacy=true'))
    const rejected = await callbackGet(handler, 'google', bad.state)
    assert.equal(rejected.status, 401)
    assert.equal((await bodyOf(rejected)).code, 'OAUTH_TOKEN_INVALID')

    fake.identify('google', { subject: 'legacy-iss', email: 'legacy@example.com', emailVerified: true })
    fake.issuer('google', 'accounts.google.com')
    const session = await loginJson(handler, 'google', '?acceptedTermsAndPrivacy=true')
    assert.equal(session.session.user.email, 'legacy@example.com')

    fake.identify('apple', { subject: 'apple.badiss', email: 'apple-iss@example.com', emailVerified: true })
    fake.issuer('apple', 'appleid.apple.com')
    const appleStart = startedFrom(await authorize(handler, 'apple', '?acceptedTermsAndPrivacy=true'))
    const appleRejected = await callbackGet(handler, 'apple', appleStart.state)
    assert.equal(appleRejected.status, 401)
    assert.equal((await bodyOf(appleRejected)).code, 'OAUTH_TOKEN_INVALID')
  } finally {
    await auth.close()
  }
})

test('facebook checks app audience and github requires a usable email', async () => {
  const fake = createFakeOAuth()
  fake.identify('facebook', {
    subject: '2002',
    email: 'fb@example.com',
    givenName: 'Fran',
    familyName: 'Book',
  })
  const { auth, handler } = open({
    features: ['oauth-facebook', 'oauth-github'],
    loginMethods: ['facebook', 'github'],
    oauth: clients({ transport: fake.transport }),
  })
  try {
    const started = startedFrom(await authorize(handler, 'facebook', '?acceptedTermsAndPrivacy=true'))
    assert.equal(started.url.origin, 'https://www.facebook.com')
    assert.equal(started.url.pathname, '/v23.0/dialog/oauth')
    assert.equal(started.url.searchParams.get('scope'), 'email,public_profile')
    assert.equal(started.url.searchParams.get('code_challenge_method'), 'S256')
    const session = await loginJson(handler, 'facebook', '?acceptedTermsAndPrivacy=true')
    assert.equal(session.session.user.email, 'fb@example.com')
    assert.deepEqual(claimsOf(session.session.accessToken).amr, ['oauth', 'facebook'])

    fake.audience('facebook', 'other-app')
    const bad = startedFrom(await authorize(handler, 'facebook', '?acceptedTermsAndPrivacy=true'))
    const rejected = await callbackGet(handler, 'facebook', bad.state)
    assert.equal(rejected.status, 401)
    assert.equal((await bodyOf(rejected)).code, 'OAUTH_TOKEN_INVALID')

    const githubStart = startedFrom(await authorize(handler, 'github', '?acceptedTermsAndPrivacy=true'))
    assert.equal(githubStart.url.origin, 'https://github.com')
    assert.equal(githubStart.url.searchParams.get('scope'), 'read:user user:email')
    fake.identify('github', { subject: '1001', email: null })
    const missingEmail = await callbackGet(handler, 'github', githubStart.state)
    assert.equal(missingEmail.status, 400)
    assert.equal((await bodyOf(missingEmail)).code, 'OAUTH_EMAIL_REQUIRED')

    fake.identify('github', {
      subject: '1001',
      emails: [{ email: 'gh@example.com', primary: true, verified: false }],
    })
    const unverifiedStart = startedFrom(await authorize(handler, 'github', '?acceptedTermsAndPrivacy=true'))
    const unverified = await callbackGet(handler, 'github', unverifiedStart.state)
    assert.equal(unverified.status, 400)
    assert.equal((await bodyOf(unverified)).code, 'OAUTH_EMAIL_REQUIRED')

    fake.identify('github', { subject: '1001', email: 'gh@example.com', emailVerified: true, name: 'Octo Cat' })
    const created = await loginJson(handler, 'github', '?acceptedTermsAndPrivacy=true')
    assert.equal(created.session.user.email, 'gh@example.com')
    assert.equal(created.session.user.firstName, 'Octo')
    assert.deepEqual(claimsOf(created.session.accessToken).amr, ['oauth', 'github'])

    fake.identify('github', { subject: '1001', email: null })
    const repeat = startedFrom(await authorize(handler, 'github', '?acceptedTermsAndPrivacy=true'))
    const repeatMissing = await callbackGet(handler, 'github', repeat.state)
    assert.equal(repeatMissing.status, 400)
    assert.equal((await bodyOf(repeatMissing)).code, 'OAUTH_EMAIL_REQUIRED')
  } finally {
    await auth.close()
  }

  const relaxed = createFakeOAuth()
  relaxed.identify('github', {
    subject: '1002',
    emails: [{ email: 'dev@example.com', primary: true, verified: false }],
    name: 'Dev Local',
  })
  const local = open({
    features: ['oauth-github'],
    loginMethods: ['github'],
    oauth: clients({
      transport: relaxed.transport,
      github: {
        clientId: 'github-client',
        clientSecret: 'github-secret-marker',
        redirectUri: REDIRECT.github,
        requireVerifiedEmail: false,
      },
    }),
  })
  try {
    const session = await loginJson(local.handler, 'github', '?acceptedTermsAndPrivacy=true')
    assert.equal(session.session.user.email, 'dev@example.com')
    assert.equal(session.session.user.emailVerifiedAt, null)
  } finally {
    await local.auth.close()
  }
})

test('apple form_post creates the user and a later login can omit email', async () => {
  const fake = createFakeOAuth()
  fake.identify('apple', { subject: '001234.abcdef', email: 'apple@example.com', emailVerified: true })
  const { auth, events, handler } = open({
    features: ['oauth-apple'],
    loginMethods: ['apple'],
    oauth: clients({ transport: fake.transport }),
  })
  try {
    const started = startedFrom(await authorize(handler, 'apple', '?acceptedTermsAndPrivacy=true'))
    assert.equal(started.url.origin, 'https://appleid.apple.com')
    assert.equal(started.url.searchParams.get('response_mode'), 'form_post')
    assert.equal(started.url.searchParams.get('scope'), 'name email')
    assert.equal(typeof started.url.searchParams.get('nonce'), 'string')
    const form = new URLSearchParams({
      code: 'auth-code',
      state: started.state,
      user: JSON.stringify({
        email: 'form-only@example.com',
        name: { firstName: 'Ada', lastName: 'Apple' },
      }),
    })
    const callback = await handler(
      new Request('http://127.0.0.1/v1/oauth/apple/callback', {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: form,
      }),
    )
    assert.equal(callback.status, 200)
    const pending = await bodyOf(callback)
    const sessionResponse = await exchange(handler, 'apple', pending.exchangeCode)
    assert.equal(sessionResponse.status, 200)
    const session = await bodyOf(sessionResponse)
    assert.equal(session.user.email, 'apple@example.com')
    assert.notEqual(session.user.email, 'form-only@example.com')
    assert.equal(session.user.firstName, 'Ada')
    assert.equal(session.user.lastName, 'Apple')
    assert.equal(typeof session.user.emailVerifiedAt, 'string')
    assert.deepEqual(claimsOf(session.accessToken).amr, ['oauth', 'apple'])

    fake.identify('apple', { subject: '001234.abcdef' })
    const again = startedFrom(await authorize(handler, 'apple', '?acceptedTermsAndPrivacy=true'))
    const repeatForm = new URLSearchParams({
      code: 'auth-code',
      state: again.state,
      user: JSON.stringify({ name: { firstName: 'Grace', lastName: 'Other' } }),
    })
    const repeat = await handler(
      new Request('http://127.0.0.1/v1/oauth/apple/callback', {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: repeatForm,
      }),
    )
    assert.equal(repeat.status, 200)
    const repeatPending = await bodyOf(repeat)
    const repeatSession = await bodyOf(await exchange(handler, 'apple', repeatPending.exchangeCode))
    assert.equal(repeatSession.user.id, session.user.id)
    assert.equal(repeatSession.user.firstName, 'Ada')
    assert.equal(repeatSession.user.email, 'apple@example.com')
    assert.equal(events.filter((event) => event.event === 'user.created').length, 1)

    fake.identify('apple', { subject: '001234.formonly' })
    const formOnlyStart = startedFrom(await authorize(handler, 'apple', '?acceptedTermsAndPrivacy=true'))
    const formOnly = await handler(
      new Request('http://127.0.0.1/v1/oauth/apple/callback', {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          code: 'auth-code',
          state: formOnlyStart.state,
          user: JSON.stringify({ email: 'victim@example.com', name: { firstName: 'Eve', lastName: 'Form' } }),
        }),
      }),
    )
    assert.equal(formOnly.status, 400)
    assert.equal((await bodyOf(formOnly)).code, 'OAUTH_EMAIL_REQUIRED')

    fake.identify('apple', { subject: '001234.unverified', email: 'unverified@example.com', emailVerified: false })
    const unverifiedStart = startedFrom(await authorize(handler, 'apple', '?acceptedTermsAndPrivacy=true'))
    const unverifiedForm = await handler(
      new Request('http://127.0.0.1/v1/oauth/apple/callback', {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          code: 'auth-code',
          state: unverifiedStart.state,
          user: JSON.stringify({ email: 'victim@example.com', name: { firstName: 'Eve', lastName: 'Form' } }),
        }),
      }),
    )
    assert.equal(unverifiedForm.status, 400)
    assert.equal((await bodyOf(unverifiedForm)).code, 'OAUTH_EMAIL_REQUIRED')

    fake.identify('apple', { subject: '001234.token', email: 'token@example.com', emailVerified: true })
    const tokenStart = startedFrom(await authorize(handler, 'apple', '?acceptedTermsAndPrivacy=true'))
    const tokenForm = new URLSearchParams({
      code: 'auth-code',
      state: tokenStart.state,
      user: JSON.stringify({ email: 'victim@example.com', name: { firstName: 'Eve', lastName: 'Form' } }),
    })
    const tokenCallback = await handler(
      new Request('http://127.0.0.1/v1/oauth/apple/callback', {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: tokenForm,
      }),
    )
    assert.equal(tokenCallback.status, 200)
    const tokenPending = await bodyOf(tokenCallback)
    const tokenSession = await bodyOf(await exchange(handler, 'apple', tokenPending.exchangeCode))
    assert.equal(tokenSession.user.email, 'token@example.com')
    assert.equal(tokenSession.user.firstName, 'Eve')
    assert.notEqual(tokenSession.user.id, session.user.id)
  } finally {
    await auth.close()
  }
})

test('link and unlink keep the last factor and do not merge by email', async () => {
  const fake = createFakeOAuth()
  fake.identify('google', { subject: 'link-subject', email: 'other@example.com', emailVerified: true })
  const { auth, handler } = open({
    features: ['oauth-google', 'oauth-facebook'],
    loginMethods: ['password', 'google', 'facebook'],
    oauth: clients({ transport: fake.transport }),
  })
  try {
    const password = await auth.users.signup({
      email: 'ada@example.com',
      password: 'Password1',
      acceptedTermsAndPrivacy: true,
    })
    const started = startedFrom(
      await authorize(handler, 'google', '?acceptedTermsAndPrivacy=true', {
        authorization: `Bearer ${password.accessToken}`,
      }),
    )
    const callback = await callbackGet(handler, 'google', started.state)
    assert.equal(callback.status, 200)
    const pending = await bodyOf(callback)
    const linked = await bodyOf(await exchange(handler, 'google', pending.exchangeCode))
    assert.equal(linked.user.id, password.user.id)
    assert.equal(linked.user.email, 'ada@example.com')

    const removed = await handler(
      new Request('http://127.0.0.1/v1/oauth/google', {
        method: 'DELETE',
        headers: { authorization: `Bearer ${password.accessToken}` },
      }),
    )
    assert.equal(removed.status, 200)
    assert.deepEqual(await bodyOf(removed), { ok: true })
    await auth.users.login({ email: 'ada@example.com', password: 'Password1' })

    fake.identify('google', { subject: 'only-google', email: 'solo@example.com', emailVerified: true })
    const solo = await loginJson(handler, 'google', '?acceptedTermsAndPrivacy=true')
    const stuck = await handler(
      new Request('http://127.0.0.1/v1/oauth/google', {
        method: 'DELETE',
        headers: { authorization: `Bearer ${solo.session.accessToken}` },
      }),
    )
    assert.equal(stuck.status, 409)
    assert.equal((await bodyOf(stuck)).code, 'CANNOT_UNLINK_LAST_FACTOR')

    fake.identify('facebook', { subject: 'solo-fb', email: 'solo.fb@example.com' })
    const facebookStart = startedFrom(
      await authorize(handler, 'facebook', '?acceptedTermsAndPrivacy=true', {
        authorization: `Bearer ${solo.session.accessToken}`,
      }),
    )
    const facebookCallback = await callbackGet(handler, 'facebook', facebookStart.state)
    const facebookPending = await bodyOf(facebookCallback)
    const facebookSession = await bodyOf(await exchange(handler, 'facebook', facebookPending.exchangeCode))
    assert.equal(facebookSession.user.id, solo.session.user.id)
    const unlinked = await handler(
      new Request('http://127.0.0.1/v1/oauth/google', {
        method: 'DELETE',
        headers: { authorization: `Bearer ${solo.session.accessToken}` },
      }),
    )
    assert.equal(unlinked.status, 200)
    const last = await handler(
      new Request('http://127.0.0.1/v1/oauth/facebook', {
        method: 'DELETE',
        headers: { authorization: `Bearer ${solo.session.accessToken}` },
      }),
    )
    assert.equal(last.status, 409)
    assert.equal((await bodyOf(last)).code, 'CANNOT_UNLINK_LAST_FACTOR')

    fake.identify('google', { subject: 'owned-subject', email: 'owned@example.com', emailVerified: true })
    const owner = await loginJson(handler, 'google', '?acceptedTermsAndPrivacy=true')
    const other = await auth.users.signup({
      email: 'other-owner@example.com',
      password: 'Password1',
      acceptedTermsAndPrivacy: true,
    })
    const steal = startedFrom(
      await authorize(handler, 'google', '?acceptedTermsAndPrivacy=true', {
        authorization: `Bearer ${other.accessToken}`,
      }),
    )
    const stolen = await callbackGet(handler, 'google', steal.state)
    assert.equal(stolen.status, 409)
    assert.equal((await bodyOf(stolen)).code, 'OAUTH_IDENTITY_IN_USE')
    assert.equal(owner.session.user.email, 'owned@example.com')
  } finally {
    await auth.close()
  }
})

test('cookie mode exempts authorize and the apple callback, not exchange', async () => {
  const fake = createFakeOAuth()
  fake.identify('apple', { subject: 'cookie.apple', email: 'cookie@example.com', emailVerified: true })
  const { auth, handler } = open({
    features: ['oauth-apple'],
    loginMethods: ['apple'],
    authMode: 'cookie',
    oauth: clients({ transport: fake.transport }),
  })
  try {
    const methods = await handler(new Request('http://127.0.0.1/v1/login-methods'))
    assert.equal(methods.status, 200)
    const started = startedFrom(await authorize(handler, 'apple', '?acceptedTermsAndPrivacy=true'))
    const form = new URLSearchParams({
      code: 'auth-code',
      state: started.state,
      user: JSON.stringify({ email: 'form-only@example.com', name: { firstName: 'Ada', lastName: 'Cookie' } }),
    })
    const callback = await handler(
      new Request('http://127.0.0.1/v1/oauth/apple/callback', {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: form,
      }),
    )
    assert.equal(callback.status, 200)
    const pending = await bodyOf(callback)
    const denied = await exchange(handler, 'apple', pending.exchangeCode)
    assert.equal(denied.status, 403)
    assert.equal((await bodyOf(denied)).code, 'CSRF_FAILED')
    const allowed = await exchange(handler, 'apple', pending.exchangeCode, { 'x-authvora-csrf': '1' })
    assert.equal(allowed.status, 200)
    const session = await bodyOf(allowed)
    assert.equal(session.accessToken, undefined)
    assert.equal(session.user.email, 'cookie@example.com')
    assert.match(allowed.headers.get('set-cookie') ?? '', /authvora_access=/)
  } finally {
    await auth.close()
  }
})

test('a failed provider request is OAUTH_PROVIDER_UNAVAILABLE', async () => {
  const fake = createFakeOAuth()
  fake.identify('google', { subject: 'down', email: 'down@example.com', emailVerified: true })
  const { auth, handler } = open({
    features: ['oauth-google'],
    loginMethods: ['google'],
    oauth: clients({
      transport: {
        bindAuthorization: (binding) => {
          assert.ok(fake.transport.bindAuthorization)
          return fake.transport.bindAuthorization(binding)
        },
        fetch: async () => new Response('upstream', { status: 503 }),
      },
    }),
  })
  try {
    const started = startedFrom(await authorize(handler, 'google', '?acceptedTermsAndPrivacy=true'))
    const failed = await callbackGet(handler, 'google', started.state)
    const body = await bodyOf(failed)
    assert.equal(failed.status, 502)
    assert.equal(body.code, 'OAUTH_PROVIDER_UNAVAILABLE')
    assert.equal(JSON.stringify(body).includes('upstream'), false)
  } finally {
    await auth.close()
  }
})

test('oauth migrations, doctor, and production config stay closed', async () => {
  const pending = open({
    autoMigrate: false,
    features: ['oauth-google', 'oauth-facebook', 'oauth-github', 'oauth-apple'],
    loginMethods: ['google', 'facebook', 'github', 'apple'],
    oauth: clients(),
  })
  try {
    const before = await pending.auth.doctor()
    assert.equal(before.ok, false)
    assert.equal(before.missingTables.includes('authvora_oauth_identities'), true)
    assert.equal(before.missingTables.includes('authvora_oauth_states'), true)
    assert.equal(before.missingTables.includes('authvora_oauth_exchange_codes'), true)
    const early = await authorize(pending.handler, 'google', '?acceptedTermsAndPrivacy=true')
    assert.equal(early.status, 503)
    assert.equal((await bodyOf(early)).code, 'MIGRATIONS_PENDING')
    const migrated = await pending.auth.migrate()
    assert.deepEqual(migrated.changed, ['core', 'oauth-google', 'oauth-facebook', 'oauth-github', 'oauth-apple'])
    for (const id of ['oauth-google', 'oauth-facebook', 'oauth-github', 'oauth-apple']) {
      const row = migrated.features.find((feature) => feature.feature === id)
      assert.equal(defined(row).version, 1)
      assert.equal(defined(row).applied, true)
    }
    const again = await pending.auth.migrate()
    assert.deepEqual(again.changed, [])
    const after = await pending.auth.doctor()
    assert.equal(after.ok, true)
    assert.equal(after.presentTables.includes('authvora_oauth_identities'), true)
    const encoded = JSON.stringify(after)
    assert.equal(encoded.includes('google-secret-marker'), false)
    assert.equal(encoded.includes('facebook-secret-marker'), false)
    assert.equal(encoded.includes('github-secret-marker'), false)
    assert.equal(encoded.includes(applePem), false)
    assert.equal(encoded.includes('PRIVATE KEY'), false)
    const redacted = JSON.stringify(pending.auth.redactedConfig())
    assert.equal(redacted.includes('google-secret-marker'), false)
    assert.equal(redacted.includes(applePem), false)
    assert.equal(redacted.includes('PRIVATE KEY'), false)
  } finally {
    await pending.auth.close()
  }

  const missingCreds = open({
    features: ['oauth-google'],
    loginMethods: ['google'],
    oauth: {},
  })
  try {
    const doctor = await missingCreds.auth.doctor()
    assert.equal(doctor.ok, false)
    assert.ok(doctor.checks.some((check) => check.code === 'OAUTH_CREDENTIALS_MISSING' && check.ok === false))
    const response = await authorize(missingCreds.handler, 'google')
    assert.equal(response.status, 403)
    assert.equal((await bodyOf(response)).code, 'LOGIN_METHOD_DISABLED')
  } finally {
    await missingCreds.auth.close()
  }

  const production = open({
    mode: 'production',
    jwtSecret: STRONG,
    bcryptCost: 12,
    features: ['oauth-github'],
    loginMethods: ['github'],
    oauth: {
      returnUrls: ['http://app.example/done'],
      github: {
        clientId: 'github-client',
        clientSecret: 'github-secret-marker',
        redirectUri: 'https://app.example/oauth/github/callback',
        requireVerifiedEmail: false,
      },
    },
  })
  try {
    const doctor = await production.auth.doctor()
    assert.equal(doctor.ok, true)
    assert.ok(doctor.warnings.includes('GITHUB_UNVERIFIED_EMAIL'))
    assert.ok(doctor.warnings.includes('OAUTH_INSECURE_REDIRECT'))
    assert.equal(JSON.stringify(doctor).includes('github-secret-marker'), false)
  } finally {
    await production.auth.close()
  }

  assert.throws(
    () =>
      createAuthvora({
        storage: { databaseUrl: 'sqlite::memory:' },
        mode: 'production',
        featureEnv: null,
        jwtSecret: STRONG,
        loginMethods: ['password'],
        oauth: { transport: { async fetch() { return new Response('no') } } },
      }),
    (error: unknown) => error instanceof AuthvoraError && error.code === 'INVALID_CONFIG' && /transport/i.test(error.message),
  )

  const fake = createFakeOAuth()
  fake.identify('google', { subject: 'invite-sub', email: 'invite@example.com', emailVerified: true })
  const invited = open({
    features: ['oauth-google'],
    loginMethods: ['google'],
    signupMode: 'inviteOnly',
    oauth: clients({ transport: fake.transport }),
  })
  try {
    const started = startedFrom(await authorize(invited.handler, 'google', '?acceptedTermsAndPrivacy=true'))
    const response = await callbackGet(invited.handler, 'google', started.state)
    assert.equal(response.status, 403)
    assert.equal((await bodyOf(response)).code, 'SIGNUP_INVITE_ONLY')
  } finally {
    await invited.auth.close()
  }
})
