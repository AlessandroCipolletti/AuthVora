import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import test from 'node:test'
import { createAuthvoraHandler } from 'authvora/http'
import { createAuthvora, AuthvoraError, type AuthvoraConfigInput, type AuthvoraEvent, type SignupInput } from 'authvora/server'
import { createFakeMailer } from 'authvora/testing'
import { rejected, type AuthHandler, present, defined } from './support.ts'

for (const key of Object.keys(process.env)) {
  if (/^AUTHVORA_(GOOGLE|FACEBOOK|GITHUB|APPLE|OAUTH|TOTP|WEBAUTHN|EMAIL_OTP|PUBLIC|LOG|MCP)_/.test(key)) delete process.env[key]
}

const SECRET = 'test-secret-test-secret-test-secret'
const PASSWORD = 'Password1'
const NEXT = 'Password2'
const RESET_MESSAGE = 'If an account exists for that email, a password reset link will be sent.'

function clock(start = '2026-04-01T00:00:00.000Z') {
  let now = Date.parse(start)
  return {
    now: () => new Date(now),
    advance(ms: number) {
      now += ms
    },
  }
}

function openReset(overrides: Partial<AuthvoraConfigInput> = {}) {
  const mailer = createFakeMailer()
  const events: AuthvoraEvent[] = []
  const auth = createAuthvora({
    storage: { databaseUrl: 'sqlite::memory:' },
    features: ['password-reset'],
    featureEnv: null,
    mode: 'test',
    loginMethods: ['password'],
    secondFactors: [],
    jwtSecret: SECRET,
    autoMigrate: true,
    bcryptCost: 4,
    authMode: 'bearer',
    requireAcceptedTerms: true,
    oauth: {},
    hooks: {
      sendMail: (message) => mailer.sendMail(message),
      onEvent: (event) => {
        events.push(event)
      },
    },
    ...overrides,
  } as AuthvoraConfigInput)
  return { auth, mailer, events }
}

function signupInput(email = 'ada@example.com'): SignupInput {
  return { email, password: PASSWORD, acceptedTermsAndPrivacy: true, firstName: 'Ada', preferredLanguage: 'it' }
}


function post(handler: AuthHandler, pathname: string, body: unknown, headers: Record<string, string> = {}) {
  return handler(
    new Request(`http://127.0.0.1${pathname}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...headers },
      body: JSON.stringify(body ?? {}),
    }),
  )
}

test('password reset is generic, single use, and revokes every session', async () => {
  const time = clock()
  const { auth, mailer, events } = openReset({ now: time.now })
  const handler = createAuthvoraHandler({ authvora: auth })
  try {
    const session = await auth.users.signup(signupInput())
    const second = await auth.users.login({ email: 'ada@example.com', password: PASSWORD })
    assert.equal(mailer.messages.length, 0)
    const unknown = await auth.password.requestReset('missing@example.com')
    const known = await auth.password.requestReset('Ada@Example.com')
    const blank = await auth.password.requestReset('')
    assert.equal(unknown.message, RESET_MESSAGE)
    assert.equal(known.message, RESET_MESSAGE)
    assert.equal(blank.message, RESET_MESSAGE)
    assert.equal(mailer.messages.length, 1)
    const message = mailer.messages[0]
    assert.equal(message.type, 'password_reset')
    assert.equal(message.to, 'ada@example.com')
    assert.equal(message.locale, 'it')
    assert.equal(message.data.firstName, 'Ada')
    assert.equal(typeof message.data.token, 'string')
    assert.equal(typeof message.data.expiresAt, 'string')
    assert.equal(JSON.stringify(events).includes(present(message.data.token)), false)
    assert.equal(events.some((event) => event.event === 'password.reset_requested' && event.userId === session.user.id), true)

    const weakToken = await rejected(auth.password.reset({ token: 'not-a-real-reset-token', password: 'short' }))
    assert.equal(weakToken.code, 'INVALID_RESET_TOKEN')
    const weak = await rejected(auth.password.reset({ token: present(message.data.token), password: 'short' }))
    assert.equal(weak.code, 'PASSWORD_TOO_WEAK')
    assert.equal(weak.httpStatus, 400)

    const reset = await auth.password.reset({ token: present(message.data.token), password: NEXT })
    assert.deepEqual(reset, { ok: true })
    assert.equal(events.some((event) => event.event === 'password.changed'), true)
    const revoked = events.find((event) => event.event === 'session.revoked' && event.reason === 'password_reset')
    assert.ok(revoked)
    const reused = await rejected(auth.password.reset({ token: present(message.data.token), password: 'Password3' }))
    assert.equal(reused.code, 'INVALID_RESET_TOKEN')
    const oldSession = await rejected(auth.sessions.refresh(session.refreshToken))
    const otherSession = await rejected(auth.sessions.refresh(second.refreshToken))
    assert.equal(oldSession.code, 'SESSION_REVOKED')
    assert.equal(otherSession.code, 'SESSION_REVOKED')
    const oldPassword = await rejected(auth.users.login({ email: 'ada@example.com', password: PASSWORD }))
    assert.equal(oldPassword.code, 'INVALID_CREDENTIALS')
    const logged = await auth.users.login({ email: 'ada@example.com', password: NEXT })
    assert.equal(logged.user.id, session.user.id)

    const httpUnknown = await post(handler, '/v1/password/request-reset', { email: 'nobody@example.com' })
    const httpKnown = await post(handler, '/v1/password/request-reset', { email: 'ada@example.com' })
    assert.equal(httpUnknown.status, 200)
    assert.equal(httpKnown.status, 200)
    assert.equal((await httpUnknown.json()).message, (await httpKnown.json()).message)
    const httpToken = defined(mailer.messages.at(-1)).data.token
    const httpReset = await post(handler, '/v1/password/reset', { token: httpToken, password: PASSWORD })
    assert.equal(httpReset.status, 200)
    assert.deepEqual(await httpReset.json(), { ok: true })
    const afterHttp = await rejected(auth.sessions.refresh(logged.refreshToken))
    assert.equal(afterHttp.code, 'SESSION_REVOKED')
  } finally {
    await auth.close()
  }
})

test('expired reset links fail and a mail error does not reveal the account', async () => {
  const time = clock()
  const { auth, mailer } = openReset({ now: time.now, passwordReset: { ttlSeconds: 60 } })
  try {
    await auth.users.signup(signupInput('expire-reset@example.com'))
    await auth.password.requestReset('expire-reset@example.com')
    const token = mailer.messages[0].data.token
    time.advance(61_000)
    const expired = await rejected(auth.password.reset({ token: present(token), password: NEXT }))
    assert.equal(expired.code, 'INVALID_RESET_TOKEN')
    assert.equal(expired.httpStatus, 400)
  } finally {
    await auth.close()
  }

  const captured = createFakeMailer()
  let fail = true
  const events: string[] = []
  const flaky = createAuthvora({
    storage: { databaseUrl: 'sqlite::memory:' },
    features: ['password-reset'],
    featureEnv: null,
    mode: 'test',
    loginMethods: ['password'],
    jwtSecret: SECRET,
    autoMigrate: true,
    bcryptCost: 4,
    hooks: {
      onEvent: (event) => {
        events.push(event.event)
      },
      sendMail(message) {
        if (fail) throw new Error('smtp down')
        captured.sendMail(message)
      },
    },
  })
  try {
    await flaky.users.signup(signupInput('flaky@example.com'))
    const hidden = await flaky.password.requestReset('flaky@example.com')
    assert.equal(hidden.message, RESET_MESSAGE)
    assert.equal(events.includes('password.reset_requested'), false)
    fail = false
    const sent = await flaky.password.requestReset('missing-or-not@example.com')
    assert.equal(sent.message, hidden.message)
    assert.equal(captured.messages.length, 0)
    await flaky.password.requestReset('flaky@example.com')
    assert.equal(captured.messages.length, 1)
    assert.equal(events.filter((event) => event === 'password.reset_requested').length, 1)
    await flaky.password.reset({ token: present(captured.messages[0].data.token), password: NEXT })
    await flaky.users.login({ email: 'flaky@example.com', password: NEXT })
  } finally {
    await flaky.close()
  }
})

test('reset tokens are hashed and the feature stays disabled until selected', async () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'authvora-reset-'))
  const databaseUrl = `sqlite:${path.join(dir, 'auth.sqlite')}`
  const mailer = createFakeMailer()
  const auth = createAuthvora({
    storage: { databaseUrl },
    features: ['password-reset'],
    featureEnv: null,
    mode: 'test',
    loginMethods: ['password'],
    jwtSecret: SECRET,
    autoMigrate: true,
    bcryptCost: 4,
    hooks: { sendMail: (message) => mailer.sendMail(message) },
  })
  try {
    await auth.users.signup(signupInput('hash-reset@example.com'))
    await auth.password.requestReset('hash-reset@example.com')
    const token = mailer.messages[0].data.token
    await auth.close()
    const db = new DatabaseSync(databaseUrl.slice('sqlite:'.length))
    try {
      const row = db.prepare('SELECT password_reset_token_hash FROM authvora_users').get()
      assert.equal(defined(row).password_reset_token_hash, createHash('sha256').update(present(token)).digest('hex'))
      assert.equal(JSON.stringify(row).includes(present(token)), false)
    } finally {
      db.close()
    }
  } finally {
    await auth.close()
    rmSync(dir, { recursive: true, force: true })
  }

  assert.throws(
    () =>
      createAuthvora({
        storage: { databaseUrl: 'sqlite::memory:' },
        features: ['password-reset'],
        featureEnv: null,
        mode: 'test',
        loginMethods: ['password'],
        jwtSecret: SECRET,
        bcryptCost: 4,
        skipEmailVerification: true,
      }),
    (error: unknown) => error instanceof AuthvoraError && error.code === 'INVALID_CONFIG',
  )

  const plain = createAuthvora({
    storage: { databaseUrl: 'sqlite::memory:' },
    features: [],
    featureEnv: null,
    mode: 'test',
    loginMethods: ['password'],
    jwtSecret: SECRET,
    autoMigrate: true,
    bcryptCost: 4,
  })
  const handler = createAuthvoraHandler({ authvora: plain })
  try {
    const disabled = await rejected(plain.password.requestReset('ada@example.com'))
    assert.equal(disabled.code, 'FEATURE_DISABLED')
    const http = await post(handler, '/v1/password/request-reset', { email: 'ada@example.com' })
    assert.equal(http.status, 404)
    assert.equal((await http.json()).code, 'FEATURE_DISABLED')
    const cookie = createAuthvora({
      storage: { databaseUrl: 'sqlite::memory:' },
      features: ['password-reset'],
      featureEnv: null,
      mode: 'test',
      loginMethods: ['password'],
      jwtSecret: SECRET,
      autoMigrate: true,
      bcryptCost: 4,
      authMode: 'cookie',
      hooks: { sendMail: (message) => mailer.sendMail(message) },
    })
    const cookies = createAuthvoraHandler({ authvora: cookie })
    try {
      const denied = await post(cookies, '/v1/password/reset', { token: 'a'.repeat(32), password: NEXT })
      assert.equal(denied.status, 403)
      assert.equal((await denied.json()).code, 'CSRF_FAILED')
    } finally {
      await cookie.close()
    }
  } finally {
    await plain.close()
  }
})
