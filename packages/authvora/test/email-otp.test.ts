import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import test from 'node:test'
import { createAuthvoraHandler } from 'authvora/http'
import { createAuthvora, AuthvoraError, type AuthvoraConfigInput, type AuthvoraEvent } from 'authvora/server'
import { createFakeMailer } from 'authvora/testing'
import { defined, present, rejected } from './support.ts'

for (const key of Object.keys(process.env)) {
  if (/^AUTHVORA_(GOOGLE|FACEBOOK|GITHUB|APPLE|OAUTH|TOTP|WEBAUTHN|EMAIL_OTP|PUBLIC|LOG|MCP)_/.test(key)) delete process.env[key]
}

const SECRET = 'test-secret-test-secret-test-secret'
const STRONG = 'production-jwt-secret-with-entropy-01'
const PASSWORD = 'Password1'
const GENERIC = 'If an account exists for that email, a sign-in code will be sent.'

function sha256(value: string) {
  return createHash('sha256').update(value).digest('hex')
}

function clock(start = Date.parse('2026-06-01T12:00:00.000Z')) {
  let current = start
  return {
    now: () => new Date(current),
    advance(ms: number) {
      current += ms
    },
  }
}

function open(mailer: ReturnType<typeof createFakeMailer>, overrides: Partial<AuthvoraConfigInput> = {}) {
  return createAuthvora({
    storage: { databaseUrl: 'sqlite::memory:' },
    features: ['email-otp'],
    featureEnv: null,
    mode: 'test',
    loginMethods: ['email_otp'],
    secondFactors: [],
    totpPolicy: 'off',
    jwtSecret: SECRET,
    autoMigrate: true,
    bcryptCost: 4,
    authMode: 'bearer',
    requireAcceptedTerms: true,
    signupMode: 'open',
    oauth: {},
    webauthn: {},
    hooks: { sendMail: (message) => mailer.sendMail(message) },
    ...overrides,
  } as AuthvoraConfigInput)
}

function claimsOf(token: string) {
  return JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString('utf8'))
}

function codeOf(mailer: ReturnType<typeof createFakeMailer>): string {
  const message = mailer.messages.at(-1)
  assert.ok(message)
  assert.equal(message.type, 'email_otp')
  const token = present(message.data.token)
  assert.match(token, /^\d{6}$/)
  return token
}


test('email OTP is six digits, lasts five minutes, and only the hash is stored', async () => {
  const time = clock()
  const logs: string[] = []
  const events: AuthvoraEvent[] = []
  const original = console.log
  console.log = (...args) => {
    logs.push(args.map((item) => String(item)).join(' '))
  }
  const mailer = createFakeMailer()
  const dir = mkdtempSync(path.join(tmpdir(), 'authvora-otp-'))
  const databaseUrl = `sqlite:${path.join(dir, 'auth.sqlite')}`
  const auth = open(mailer, {
    storage: { databaseUrl },
    now: () => time.now(),
    loginMethods: ['password', 'email_otp'],
    hooks: {
      sendMail: (message) => mailer.sendMail(message),
      onEvent: (event) => {
        events.push(event)
      },
    },
  })
  try {
    assert.equal(auth.loginMethods.get().methods.includes('email_otp'), true)
    const unknown = await auth.emailOtp.request('missing@example.com')
    assert.equal(unknown.message, GENERIC)
    assert.equal(mailer.messages.length, 0)
    await auth.users.signup({ email: 'ada@example.com', password: PASSWORD, acceptedTermsAndPrivacy: true })
    const known = await auth.emailOtp.request('Ada@Example.com', { ip: '203.0.113.10' })
    assert.equal(known.message, unknown.message)
    const code = codeOf(mailer)
    assert.equal(Date.parse(present(mailer.messages[0].data.expiresAt)) - time.now().getTime(), 5 * 60 * 1000)
    const previous = code
    await auth.emailOtp.request('ada@example.com')
    const next = codeOf(mailer)
    assert.notEqual(next, previous)
    const stale = await rejected(auth.emailOtp.verify({ email: 'ada@example.com', code: previous }))
    assert.equal(stale.code, 'EMAIL_OTP_INVALID')
    time.advance(5 * 60 * 1000 - 1000)
    const session = await auth.emailOtp.verify({ email: 'ada@example.com', code: next })
    assert.equal(session.user.email, 'ada@example.com')
    assert.deepEqual(claimsOf(session.accessToken).amr, ['email_otp'])
    const reused = await rejected(auth.emailOtp.verify({ email: 'ada@example.com', code: next }))
    assert.equal(reused.code, 'EMAIL_OTP_INVALID')
    assert.equal(events.some((event) => event.event === 'email_otp.requested'), true)
    assert.equal(events.some((event) => event.event === 'email_otp.verified'), true)
    assert.equal(JSON.stringify(events).includes(next), false)
    assert.equal(logs.some((line) => line.includes(next) || line.includes(previous)), false)

    await auth.emailOtp.request('ada@example.com')
    const expiring = codeOf(mailer)
    time.advance(5 * 60 * 1000)
    const expired = await rejected(auth.emailOtp.verify({ email: 'ada@example.com', code: expiring }))
    assert.equal(expired.code, 'EMAIL_OTP_EXPIRED')

    await auth.emailOtp.request('ada@example.com')
    const burned = codeOf(mailer)
    for (let attempt = 0; attempt < 5; attempt += 1) {
      const failed = await rejected(auth.emailOtp.verify({ email: 'ada@example.com', code: '000000' }))
      assert.equal(failed.code, 'EMAIL_OTP_INVALID')
    }
    const locked = await rejected(auth.emailOtp.verify({ email: 'ada@example.com', code: burned }))
    assert.equal(locked.code, 'EMAIL_OTP_INVALID')
  } finally {
    console.log = original
    await auth.close()
    const db = new DatabaseSync(databaseUrl.slice('sqlite:'.length))
    try {
      const rows = db.prepare('SELECT code_hash, ip FROM authvora_email_login_otps').all()
      assert.equal(rows.length >= 1, true)
      assert.equal(rows.every((row) => /^[a-f0-9]{64}$/.test(present(row.code_hash))), true)
      assert.equal(rows.some((row) => row.code_hash === sha256(present(mailer.messages[0].data.token))), true)
      assert.equal(rows.some((row) => row.ip === '203.0.113.10'), true)
      for (const message of mailer.messages) {
        assert.equal(rows.some((row) => row.code_hash === message.data.token), false)
      }
    } finally {
      db.close()
      rmSync(dir, { recursive: true, force: true })
    }
  }
})

test('unknown addresses stay generic, signup is opt-in, and a disabled account is refused', async () => {
  const mailer = createFakeMailer()
  const down = open(mailer, {
    loginMethods: ['password', 'email_otp'],
    hooks: {
      sendMail() {
        throw new Error('smtp down')
      },
    },
  })
  try {
    await down.users.signup({ email: 'ada@example.com', password: PASSWORD, acceptedTermsAndPrivacy: true })
    const sent = await down.emailOtp.request('ada@example.com')
    assert.equal(sent.message, GENERIC)
    assert.equal(mailer.messages.length, 0)
  } finally {
    await down.close()
  }

  const closed = createFakeMailer()
  const signup = open(closed, { emailOtpAllowSignup: true, loginMethods: ['email_otp'] })
  try {
    const early = await rejected(signup.emailOtp.verify({ email: 'new@example.com', code: '123456', acceptedTermsAndPrivacy: true }))
    assert.equal(early.code, 'EMAIL_OTP_INVALID')
    await signup.emailOtp.request('new@example.com')
    const code = codeOf(closed)
    const terms = await rejected(signup.emailOtp.verify({ email: 'new@example.com', code }))
    assert.equal(terms.code, 'LEGAL_ACCEPTANCE_REQUIRED')
    const session = await signup.emailOtp.verify({ email: 'new@example.com', code, acceptedTermsAndPrivacy: true })
    assert.equal(session.user.email, 'new@example.com')
    assert.equal(typeof session.user.emailVerifiedAt, 'string')
    assert.equal(typeof session.user.termsAcceptedAt, 'string')
  } finally {
    await signup.close()
  }

  const time = clock()
  const mail = createFakeMailer()
  const dir = mkdtempSync(path.join(tmpdir(), 'authvora-otp-off-'))
  const databaseUrl = `sqlite:${path.join(dir, 'auth.sqlite')}`
  const auth = open(mail, { storage: { databaseUrl }, now: () => time.now(), loginMethods: ['password', 'email_otp'] })
  try {
    await auth.users.signup({ email: 'ada@example.com', password: PASSWORD, acceptedTermsAndPrivacy: true })
    await auth.emailOtp.request('ada@example.com')
    codeOf(mail)
  } finally {
    await auth.close()
  }
  const db = new DatabaseSync(databaseUrl.slice('sqlite:'.length))
  try {
    db.prepare('UPDATE authvora_users SET disabled = 1 WHERE email = ?').run('ada@example.com')
  } finally {
    db.close()
  }
  const nextMail = createFakeMailer()
  const next = open(nextMail, { storage: { databaseUrl }, now: () => time.now(), loginMethods: ['password', 'email_otp'] })
  try {
    const code = defined(mail.messages.at(-1)).data.token
    const error = await rejected(next.emailOtp.verify({ email: 'ada@example.com', code }))
    assert.equal(error.code, 'ACCOUNT_DISABLED')
  } finally {
    await next.close()
    rmSync(dir, { recursive: true, force: true })
  }
})

test('email OTP discovery, mail doctor, and required TOTP still challenge', async () => {
  const bare = open(createFakeMailer(), { hooks: {}, loginMethods: ['password', 'email_otp'] })
  try {
    assert.equal(bare.loginMethods.get().methods.includes('email_otp'), false)
    const error = await rejected(bare.emailOtp.request('ada@example.com'))
    assert.equal(error.code, 'LOGIN_METHOD_DISABLED')
    const report = await bare.doctor()
    assert.equal(report.ok, false)
    assert.equal(report.checks.some((check) => check.code === 'EMAIL_OTP_MAIL_MISSING'), true)
  } finally {
    await bare.close()
  }

  const unlisted = open(createFakeMailer(), { loginMethods: ['password'] })
  try {
    const report = await unlisted.doctor()
    assert.equal(report.checks.some((check) => check.code === 'EMAIL_OTP_METHOD_UNLISTED'), true)
  } finally {
    await unlisted.close()
  }

  const mailer = createFakeMailer()
  const auth = open(mailer, {
    features: ['email-otp', 'totp'],
    loginMethods: ['email_otp'],
    secondFactors: ['totp'],
    totpPolicy: 'required',
    totpPepper: 'totp-pepper-totp-pepper-totp-pepper-01',
    emailOtpAllowSignup: true,
  })
  try {
    const handler = createAuthvoraHandler({ authvora: auth })
    await auth.emailOtp.request('ada@example.com')
    const response = await handler(
      new Request('http://127.0.0.1/v1/login/email-otp/verify', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ email: 'ada@example.com', code: codeOf(mailer), acceptedTermsAndPrivacy: true }),
      }),
    )
    assert.equal(response.status, 401)
    const body = await response.json()
    assert.equal(body.code, 'MFA_REQUIRED')
    assert.equal(body.enrollmentRequired, true)
    assert.equal(body.accessToken, undefined)
    assert.equal(typeof body.mfaToken, 'string')
    const request = await handler(
      new Request('http://127.0.0.1/v1/login/email-otp/request', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ email: 'ada@example.com' }),
      }),
    )
    assert.equal(request.status, 200)
    assert.equal((await request.json()).message, GENERIC)
  } finally {
    await auth.close()
  }

  assert.throws(
    () =>
      createAuthvora({
        storage: { databaseUrl: 'sqlite::memory:' },
        features: ['email-otp'],
        featureEnv: null,
        mode: 'production',
        loginMethods: ['email_otp'],
        jwtSecret: STRONG,
        bcryptCost: 12,
        oauth: {},
        logAuthEmailsToConsole: true,
      }),
    (error: unknown) => error instanceof AuthvoraError && error.code === 'INVALID_CONFIG',
  )
})
