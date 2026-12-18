import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import test from 'node:test'
import { createAuthvoraHandler } from 'authvora/http'
import { assertEmailVerificationUnlocked, createAuthvora, isEmailVerificationLockout, AuthvoraError, type AuthvoraConfigInput, type AuthvoraEvent, type SignupInput } from 'authvora/server'
import { createFakeMailer } from 'authvora/testing'
import { present, rejected, type AuthHandler, defined } from './support.ts'

for (const key of Object.keys(process.env)) {
  if (/^AUTHVORA_(GOOGLE|FACEBOOK|GITHUB|APPLE|OAUTH|TOTP|WEBAUTHN|EMAIL_OTP|PUBLIC|LOG|MCP)_/.test(key)) delete process.env[key]
}

const SECRET = 'test-secret-test-secret-test-secret'
const STRONG = 'recipe-jwt-secret-with-enough-entropy-01'
const PASSWORD = 'Password1'
const GENERIC_VERIFY = 'A new verification link has been sent.'

function clock(start = '2026-01-01T00:00:00.000Z') {
  let now = Date.parse(start)
  return {
    now: () => new Date(now),
    advance(ms: number) {
      now += ms
    },
  }
}

function openMail(overrides: Partial<AuthvoraConfigInput> = {}) {
  const mailer = createFakeMailer()
  const events: AuthvoraEvent[] = []
  const auth = createAuthvora({
    storage: { databaseUrl: 'sqlite::memory:' },
    features: ['email-verification'],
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

function signupInput(email = 'ada@example.com', extra: Partial<SignupInput> = {}): SignupInput {
  return { email, password: PASSWORD, acceptedTermsAndPrivacy: true, firstName: 'Ada', preferredLanguage: 'en', ...extra }
}

function tokenOf(mailer: ReturnType<typeof createFakeMailer>, type = 'email_verification'): string {
  const message = [...mailer.messages].reverse().find((item) => item.type === type)
  assert.ok(message, type)
  return present(message.data.token)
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

function sha256(value: string) {
  return createHash('sha256').update(value).digest('hex')
}

test('verification mail, confirm, grace, and resend cooldown', async () => {
  const time = clock()
  const { auth, mailer, events } = openMail({ now: time.now })
  try {
    const session = await auth.users.signup(signupInput())
    assert.equal(session.user.emailVerifiedAt, null)
    assert.equal(mailer.messages.length, 1)
    const first = mailer.messages[0]
    assert.equal(first.type, 'email_verification')
    assert.equal(first.to, 'ada@example.com')
    assert.equal(first.locale, 'en')
    assert.equal(first.data.firstName, 'Ada')
    assert.equal(typeof first.data.token, 'string')
    assert.equal(typeof first.data.expiresAt, 'string')
    assert.equal(JSON.stringify(events).includes(present(first.data.token)), false)
    assert.equal(JSON.stringify(session).includes(present(first.data.token)), false)

    const verified = await auth.sessions.verifyAccess(session.accessToken)
    assert.equal(verified.emailVerificationLockout, false)
    assert.equal(verified.emailVerificationHoursRemaining, 24)
    const status = await auth.email.lockoutStatus(session.user.id)
    assert.deepEqual(status, { lockout: false, hoursRemaining: 24 })
    assert.equal(isEmailVerificationLockout(session.user, { graceHours: 24 }, time.now()), false)
    assertEmailVerificationUnlocked(session.user, { graceHours: 24 }, time.now())

    const cooled = await rejected(auth.email.send(session.accessToken))
    assert.equal(cooled.code, 'RESEND_COOLDOWN')
    assert.equal(cooled.httpStatus, 429)
    assert.equal(cooled.details.retryAfterSeconds, 60)

    const confirmed = await auth.email.confirm(present(first.data.token))
    assert.equal(typeof confirmed.user.emailVerifiedAt, 'string')
    assert.equal(confirmed.user.emailVerifiedAt, confirmed.user.updatedAt)
    assert.notEqual(confirmed.sessionId, session.sessionId)
    assert.equal(events.filter((event) => event.event === 'email.verified').length, 1)
    assert.equal(mailer.messages.filter((message) => message.type === 'email_verified').length, 1)
    assert.equal(defined(mailer.messages.find((message) => message.type === 'email_verified')).data.token, undefined)
    const again = await rejected(auth.email.confirm(present(first.data.token)))
    assert.equal(again.code, 'INVALID_VERIFICATION_TOKEN')
    assert.equal(again.httpStatus, 400)
    assert.equal(events.filter((event) => event.event === 'email.verified').length, 1)
    assert.equal(mailer.messages.filter((message) => message.type === 'email_verified').length, 1)
    const already = await rejected(auth.email.send(confirmed.accessToken))
    assert.equal(already.code, 'INVALID_INPUT')

    const locked = await auth.sessions.verifyAccess(confirmed.accessToken)
    assert.equal(locked.emailVerificationLockout, false)
  } finally {
    await auth.close()
  }
})

test('unverified verify stays open inside grace and reports lockout after it', async () => {
  const time = clock()
  const { auth, mailer } = openMail({ now: time.now })
  const handler = createAuthvoraHandler({ authvora: auth })
  try {
    const signup = await post(handler, '/v1/signup', signupInput('grace@example.com'))
    assert.equal(signup.status, 201)
    const created = await signup.json()
    const inside = await post(handler, '/v1/verify', {}, { authorization: `Bearer ${created.accessToken}` })
    assert.equal(inside.status, 200)
    const insideBody = await inside.json()
    assert.equal(insideBody.emailVerificationLockout, false)
    assert.equal(insideBody.emailVerificationHoursRemaining, 24)

    const signupToken = tokenOf(mailer)
    time.advance(24 * 3_600_000 + 1)
    const login = await post(handler, '/v1/login', { email: 'grace@example.com', password: PASSWORD })
    assert.equal(login.status, 200)
    const logged = await login.json()
    const outside = await post(handler, '/v1/verify', {}, { authorization: `Bearer ${logged.accessToken}` })
    assert.equal(outside.status, 200)
    const outsideBody = await outside.json()
    assert.equal(outsideBody.emailVerificationLockout, true)
    assert.equal(outsideBody.emailVerificationHoursRemaining, null)
    assert.equal(isEmailVerificationLockout(outsideBody.user, { graceHours: 24 }, time.now()), true)
    assert.throws(
      () => assertEmailVerificationUnlocked(outsideBody.user, { graceHours: 24 }, time.now()),
      (error: unknown) => error instanceof AuthvoraError && error.code === 'EMAIL_NOT_VERIFIED_LOCKOUT' && error.httpStatus === 403,
    )
    const expiredLink = await post(handler, '/v1/email/confirm', { token: signupToken })
    assert.equal(expiredLink.status, 400)
    assert.equal((await expiredLink.json()).code, 'INVALID_VERIFICATION_TOKEN')

    const resent = await post(handler, '/v1/email/resend', {}, { authorization: `Bearer ${logged.accessToken}` })
    assert.equal(resent.status, 200)
    assert.equal((await resent.json()).message, GENERIC_VERIFY)
    const firstResend = defined(mailer.messages.at(-1)).data.token
    const early = await post(handler, '/v1/email/resend', {}, { authorization: `Bearer ${logged.accessToken}` })
    assert.equal(early.status, 429)
    const earlyBody = await early.json()
    assert.equal(earlyBody.code, 'RESEND_COOLDOWN')
    assert.equal(typeof earlyBody.retryAfterSeconds, 'number')
    assert.equal(early.headers.get('retry-after'), String(earlyBody.retryAfterSeconds))

    time.advance(61_000)
    const resentAgain = await post(handler, '/v1/email/resend', {}, { authorization: `Bearer ${logged.accessToken}` })
    assert.equal(resentAgain.status, 200)
    const latest = defined(mailer.messages.at(-1)).data.token
    assert.notEqual(latest, firstResend)
    const stale = await post(handler, '/v1/email/confirm', { token: firstResend })
    assert.equal(stale.status, 400)
    assert.equal((await stale.json()).code, 'INVALID_VERIFICATION_TOKEN')
    const fresh = await post(handler, '/v1/email/confirm', { token: latest })
    assert.equal(fresh.status, 200)
    assert.equal(typeof (await fresh.json()).user.emailVerifiedAt, 'string')
    const replay = await post(handler, '/v1/email/confirm', { token: latest })
    assert.equal(replay.status, 400)
    assert.equal((await replay.json()).code, 'INVALID_VERIFICATION_TOKEN')
  } finally {
    await auth.close()
  }
})

test('invalid, expired, and failed verification mail', async () => {
  const time = clock()
  const { auth, mailer } = openMail({ now: time.now, emailVerification: { tokenTtlHours: 1 } })
  try {
    const missing = await rejected(auth.email.confirm('not-a-real-token-value'))
    assert.equal(missing.code, 'INVALID_VERIFICATION_TOKEN')
    assert.equal(missing.httpStatus, 400)
    const session = await auth.users.signup(signupInput('expire@example.com'))
    const token = tokenOf(mailer)
    time.advance(3_600_000 + 1)
    const expired = await rejected(auth.email.confirm(token))
    assert.equal(expired.code, 'INVALID_VERIFICATION_TOKEN')
    assert.equal(session.user.emailVerifiedAt, null)
  } finally {
    await auth.close()
  }

  let calls = 0
  const flaky = openMail({
    hooks: {
      sendMail() {
        calls += 1
        if (calls === 1) throw new Error('smtp down')
      },
    },
  })
  try {
    const failed = await rejected(flaky.auth.users.signup(signupInput('retry@example.com')))
    assert.equal(failed.code, 'EMAIL_SEND_FAILED')
    assert.equal(failed.httpStatus, 502)
    const created = await flaky.auth.users.signup(signupInput('retry@example.com'))
    assert.equal(created.user.email, 'retry@example.com')
  } finally {
    await flaky.auth.close()
  }
})

test('skip verification, console delivery, and startup guards', async () => {
  const skipped = openMail({ skipEmailVerification: true, hooks: {} })
  try {
    const session = await skipped.auth.users.signup(signupInput('skip@example.com'))
    assert.equal(typeof session.user.emailVerifiedAt, 'string')
    assert.equal(skipped.mailer.messages.length, 0)
    assert.equal((await skipped.auth.sessions.verifyAccess(session.accessToken)).emailVerificationLockout, false)
    const send = await rejected(skipped.auth.email.send(session.accessToken))
    assert.equal(send.code, 'INVALID_INPUT')
  } finally {
    await skipped.auth.close()
  }

  const lines: string[] = []
  const original = console.log
  console.log = (...parts) => {
    lines.push(parts.map(String).join(' '))
  }
  const logged = createAuthvora({
    storage: { databaseUrl: 'sqlite::memory:' },
    features: ['email-verification'],
    featureEnv: null,
    mode: 'test',
    loginMethods: ['password'],
    jwtSecret: SECRET,
    autoMigrate: true,
    bcryptCost: 4,
    logAuthEmailsToConsole: true,
    now: () => new Date('2026-03-01T00:00:00.000Z'),
  })
  try {
    await logged.users.signup(signupInput('console@example.com'))
    const body = lines.join('\n')
    assert.match(body, /\[authvora\] email_verification console@example.com/)
    const token = body.trim().split('\n').at(-1)
    const confirmed = await logged.email.confirm(present(token))
    assert.equal(typeof confirmed.user.emailVerifiedAt, 'string')
    assert.match(lines.join('\n'), /\[authvora\] email_verified console@example.com/)
  } finally {
    console.log = original
    await logged.close()
  }

  assert.throws(
    () => openMail({ hooks: {} }),
    (error: unknown) => error instanceof AuthvoraError && error.code === 'INVALID_CONFIG',
  )
  assert.throws(
    () => openMail({ emailVerification: { graceHours: 0 } }),
    (error: unknown) => error instanceof AuthvoraError && error.code === 'INVALID_CONFIG',
  )
  assert.throws(
    () =>
      createAuthvora({
        storage: { databaseUrl: 'sqlite::memory:' },
        features: [],
        featureEnv: null,
        mode: 'production',
        loginMethods: ['password'],
        jwtSecret: STRONG,
        bcryptCost: 12,
        logAuthEmailsToConsole: true,
      }),
    (error: unknown) => error instanceof AuthvoraError && error.code === 'INVALID_CONFIG',
  )
  assert.throws(
    () =>
      createAuthvora({
        storage: { databaseUrl: 'sqlite::memory:' },
        features: [],
        featureEnv: null,
        mode: 'production',
        loginMethods: ['password'],
        jwtSecret: STRONG,
        bcryptCost: 12,
        skipEmailVerification: true,
      }),
    (error: unknown) => error instanceof AuthvoraError && error.code === 'INVALID_CONFIG',
  )

  const dev = openMail({
    mode: 'development',
    jwtSecret: STRONG,
    bcryptCost: 12,
    skipEmailVerification: true,
    logAuthEmailsToConsole: true,
    hooks: {},
  })
  try {
    const doctor = await dev.auth.doctor()
    assert.equal(doctor.ok, true)
    assert.ok(doctor.warnings.includes('AUTH_EMAILS_CONSOLE'))
    assert.ok(doctor.warnings.includes('SKIP_EMAIL_VERIFICATION'))
    assert.equal(JSON.stringify(doctor).includes(STRONG), false)
  } finally {
    await dev.auth.close()
  }
})

test('verification tokens are stored as hashes and disabled routes stay unmounted', async () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'authvora-mail-'))
  const databaseUrl = `sqlite:${path.join(dir, 'auth.sqlite')}`
  const mailer = createFakeMailer()
  const auth = createAuthvora({
    storage: { databaseUrl },
    features: ['email-verification'],
    featureEnv: null,
    mode: 'test',
    loginMethods: ['password'],
    jwtSecret: SECRET,
    autoMigrate: true,
    bcryptCost: 4,
    hooks: { sendMail: (message) => mailer.sendMail(message) },
  })
  try {
    await auth.users.signup(signupInput('hash@example.com'))
    const token = tokenOf(mailer)
    await auth.close()
    const file = databaseUrl.slice('sqlite:'.length)
    const db = new DatabaseSync(file)
    try {
      const row = db.prepare('SELECT email_verification_token_hash FROM authvora_users').get()
      assert.equal(defined(row).email_verification_token_hash, sha256(token))
      assert.equal(JSON.stringify(row).includes(token), false)
    } finally {
      db.close()
    }
    const confirmed = createAuthvora({
      storage: { databaseUrl },
      features: ['email-verification'],
      featureEnv: null,
      mode: 'test',
      loginMethods: ['password'],
      jwtSecret: SECRET,
      autoMigrate: true,
      bcryptCost: 4,
      hooks: { sendMail: (message) => mailer.sendMail(message) },
    })
    try {
      const session = await confirmed.email.confirm(token)
      assert.equal(typeof session.user.emailVerifiedAt, 'string')
      const reused = await rejected(confirmed.email.confirm(token))
      assert.equal(reused.code, 'INVALID_VERIFICATION_TOKEN')
    } finally {
      await confirmed.close()
    }
    const after = new DatabaseSync(file)
    try {
      const row = after.prepare('SELECT email_verification_token_hash, email_verified_at FROM authvora_users').get()
      assert.equal(defined(row).email_verification_token_hash, null)
      assert.equal(typeof defined(row).email_verified_at, 'string')
    } finally {
      after.close()
    }
  } finally {
    await auth.close()
    rmSync(dir, { recursive: true, force: true })
  }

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
    const disabled = await rejected(plain.email.confirm('a'.repeat(32)))
    assert.equal(disabled.code, 'FEATURE_DISABLED')
    assert.equal(disabled.httpStatus, 404)
    const http = await post(handler, '/v1/email/confirm', { token: 'a'.repeat(32) })
    assert.equal(http.status, 404)
    assert.equal((await http.json()).code, 'FEATURE_DISABLED')
    const session = await plain.users.signup(signupInput('plain@example.com'))
    const verified = await plain.sessions.verifyAccess(session.accessToken)
    assert.equal('emailVerificationLockout' in verified, false)
    assert.equal(session.user.emailVerifiedAt, null)
  } finally {
    await plain.close()
  }
})

test('cookie mode still requires csrf on resend', async () => {
  const { auth } = openMail({ authMode: 'cookie' })
  const handler = createAuthvoraHandler({ authvora: auth })
  try {
    const signup = await post(handler, '/v1/signup', signupInput('cookie-mail@example.com'), { 'x-authvora-csrf': '1' })
    assert.equal(signup.status, 201)
    const header = signup.headers.getSetCookie().map((line) => line.split(';')[0]).join('; ')
    const denied = await post(handler, '/v1/email/resend', {}, { cookie: header })
    assert.equal(denied.status, 403)
    assert.equal((await denied.json()).code, 'CSRF_FAILED')
  } finally {
    await auth.close()
  }
})

test('an unverified duplicate signup refreshes verification mail', async () => {
  const time = clock()
  const { auth, mailer, events } = openMail({ now: time.now })
  try {
    const first = await auth.users.signup(signupInput('retry@example.com'))
    const firstToken = tokenOf(mailer)
    assert.equal(mailer.messages.length, 1)
    const cooled = await rejected(auth.users.signup(signupInput('retry@example.com')))
    assert.equal(cooled.code, 'RESEND_COOLDOWN')
    assert.equal(cooled.httpStatus, 429)
    assert.equal(mailer.messages.length, 1)
    assert.equal(events.filter((event) => event.event === 'user.created').length, 1)
    const wrong = await rejected(auth.users.signup({ ...signupInput('retry@example.com'), password: 'Otherpass1' }))
    assert.equal(wrong.code, 'EMAIL_IN_USE')
    assert.equal(wrong.httpStatus, 409)
    assert.equal(mailer.messages.length, 1)

    time.advance(61_000)
    const stillWrong = await rejected(auth.users.signup({ ...signupInput('retry@example.com'), password: 'Otherpass1' }))
    assert.equal(stillWrong.code, 'EMAIL_IN_USE')
    assert.equal(mailer.messages.length, 1)
    assert.equal(tokenOf(mailer), firstToken)
    const second = await auth.users.signup(signupInput('retry@example.com'))
    assert.equal(second.user.id, first.user.id)
    assert.equal(second.user.emailVerifiedAt, null)
    assert.notEqual(second.sessionId, first.sessionId)
    assert.equal(mailer.messages.length, 2)
    const secondToken = tokenOf(mailer)
    assert.notEqual(secondToken, firstToken)
    assert.equal(events.filter((event) => event.event === 'user.created').length, 1)
    const stale = await rejected(auth.email.confirm(firstToken))
    assert.equal(stale.code, 'INVALID_VERIFICATION_TOKEN')
    const confirmed = await auth.email.confirm(secondToken)
    assert.equal(confirmed.user.id, first.user.id)
    assert.equal(typeof confirmed.user.emailVerifiedAt, 'string')
    const duplicate = await rejected(auth.users.signup(signupInput('retry@example.com')))
    assert.equal(duplicate.code, 'EMAIL_IN_USE')
    assert.equal(duplicate.httpStatus, 409)
    const logged = await auth.users.login({ email: 'retry@example.com', password: PASSWORD })
    assert.equal(logged.user.id, first.user.id)
  } finally {
    await auth.close()
  }

  const disabled = openMail({ features: ['email-verification', 'account-lifecycle'] })
  try {
    const session = await disabled.auth.users.signup(signupInput('off@example.com'))
    await disabled.auth.users.disable(session.user.id)
    const blocked = await rejected(disabled.auth.users.signup(signupInput('off@example.com')))
    assert.equal(blocked.code, 'EMAIL_IN_USE')
    const black = await disabled.auth.users.signup(signupInput('black@example.com'))
    await disabled.auth.users.blacklist(black.user.id)
    const blackBlocked = await rejected(disabled.auth.users.signup(signupInput('black@example.com')))
    assert.equal(blackBlocked.code, 'EMAIL_IN_USE')
    const gone = await disabled.auth.users.signup(signupInput('gone@example.com'))
    await disabled.auth.users.softDelete(gone.user.id)
    const goneBlocked = await rejected(disabled.auth.users.signup(signupInput('gone@example.com')))
    assert.equal(goneBlocked.code, 'EMAIL_IN_USE')
  } finally {
    await disabled.auth.close()
  }
})

test('an unverified signup retry honors the login lock', async () => {
  const time = clock()
  const { auth, mailer } = openMail({
    now: time.now,
    features: ['email-verification', 'login-abuse-protection'],
    loginAbuse: { maxFailures: 2, windowMinutes: 15 },
  })
  try {
    await auth.users.signup(signupInput('lock-retry@example.com'))
    assert.equal(mailer.messages.length, 1)
    const wrong = await rejected(auth.users.signup({ ...signupInput('lock-retry@example.com'), password: 'Otherpass1' }))
    assert.equal(wrong.code, 'EMAIL_IN_USE')
    const tripped = await rejected(auth.users.signup({ ...signupInput('lock-retry@example.com'), password: 'Otherpass1' }))
    assert.equal(tripped.code, 'ACCOUNT_TEMPORARILY_LOCKED')
    assert.equal(tripped.httpStatus, 429)
    const blocked = await rejected(auth.users.signup(signupInput('lock-retry@example.com')))
    assert.equal(blocked.code, 'ACCOUNT_TEMPORARILY_LOCKED')
    assert.equal(mailer.messages.length, 1)
    time.advance(15 * 60 * 1000 + 1)
    const second = await auth.users.signup(signupInput('lock-retry@example.com'))
    assert.equal(second.user.id.length > 0, true)
    assert.equal(second.user.emailVerifiedAt, null)
    assert.equal(mailer.messages.length, 2)
  } finally {
    await auth.close()
  }
})
