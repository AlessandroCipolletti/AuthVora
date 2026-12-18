import assert from 'node:assert/strict'
import test from 'node:test'
import { createAuthvoraHandler } from 'authvora/http'
import { createAuthvora, AuthvoraError, type Authvora, type AuthvoraConfigInput, type SignupInput, type RequestContext, type CaptchaVerifyInput } from 'authvora/server'
import { createFakeMailer, totpCode } from 'authvora/testing'
import { defined, present, rejected, requireRecord, type AuthHandler } from './support.ts'

for (const key of Object.keys(process.env)) {
  if (key === 'AUTHVORA_AUTH_MODE' || key.startsWith('AUTHVORA_LOGIN_ABUSE_') || key.startsWith('AUTHVORA_MCP_')) delete process.env[key]
}

const SECRET = 'test-secret-test-secret-test-secret'
const STRONG = 'production-jwt-secret-with-entropy-01'
const PEPPER = 'totp-pepper-totp-pepper-totp-pepper-01'
const PASSWORD = 'Password1'
const RESET_MESSAGE = 'If an account exists for that email, a password reset link will be sent.'
const OTP_MESSAGE = 'If an account exists for that email, a sign-in code will be sent.'

function clock(start = Date.parse('2026-06-01T12:00:00.000Z')) {
  let current = start
  return {
    now: () => new Date(current),
    advance(ms: number) {
      current += ms
    },
  }
}

function open(overrides: Partial<AuthvoraConfigInput> = {}) {
  return createAuthvora({
    storage: { databaseUrl: 'sqlite::memory:' },
    features: ['login-abuse-protection'],
    featureEnv: null,
    mode: 'test',
    loginMethods: ['password'],
    secondFactors: [],
    jwtSecret: SECRET,
    autoMigrate: true,
    bcryptCost: 4,
    authMode: 'bearer',
    requireAcceptedTerms: true,
    signupMode: 'open',
    oauth: {},
    webauthn: {},
    loginAbuse: { maxFailures: 3, windowMinutes: 15 },
    ...overrides,
  } as AuthvoraConfigInput)
}

function signupInput(email = 'ada@example.com'): SignupInput {
  return { email, password: PASSWORD, acceptedTermsAndPrivacy: true }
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

function wrongCode(secret: string, now: Date) {
  const banned = new Set([-1, 0, 1].map((step) => totpCode(secret, now, step)))
  for (let value = 0; value < 1_000_000; value += 1) {
    const candidate = String(value).padStart(6, '0')
    if (!banned.has(candidate)) return candidate
  }
  return '000000'
}


async function failLogin(auth: Authvora, email: string, context?: RequestContext) {
  return rejected(auth.users.login({ email, password: 'wrong-password' }, context))
}

test('migration creates authvora_auth_attempts and a missing baseline blocks login', async () => {
  const auth = open()
  try {
    const doctor = await auth.doctor()
    assert.equal(doctor.presentTables.includes('authvora_auth_attempts'), true)
    const again = await auth.migrate()
    assert.deepEqual(again.changed, [])
  } finally {
    await auth.close()
  }

  const pending = open({ autoMigrate: false })
  try {
    const error = await failLogin(pending, 'ada@example.com')
    assert.equal(error.code, 'MIGRATIONS_PENDING')
  } finally {
    await pending.close()
  }

  assert.throws(() => open({ loginAbuse: { maxFailures: 0, windowMinutes: 15 } }), (error: unknown) => error instanceof AuthvoraError && error.code === 'INVALID_CONFIG')
})

test('login locks on the threshold, hides unknown emails, and recovers after the window', async () => {
  const time = clock()
  const auth = open({ now: () => time.now() })
  try {
    const created = await auth.users.signup(signupInput())
    const unknown = await failLogin(auth, 'missing@example.com')
    assert.equal(unknown.code, 'INVALID_CREDENTIALS')
    assert.equal(unknown.message, 'Invalid email or password.')

    assert.equal((await failLogin(auth, 'Ada@Example.com')).code, 'INVALID_CREDENTIALS')
    assert.equal((await failLogin(auth, 'ada@example.com')).code, 'INVALID_CREDENTIALS')
    const locked = await failLogin(auth, 'ada@example.com')
    assert.equal(locked.code, 'ACCOUNT_TEMPORARILY_LOCKED')
    assert.equal(locked.httpStatus, 429)
    assert.equal(locked.details.retryAfterSeconds, 15 * 60)

    const correct = await rejected(auth.users.login({ email: 'ada@example.com', password: PASSWORD }))
    assert.equal(correct.code, 'ACCOUNT_TEMPORARILY_LOCKED')
    assert.equal((await auth.sessions.listForUser(created.user.id)).length, 1)

    const stuffed = await failLogin(auth, 'missing@example.com')
    assert.equal(stuffed.code, 'INVALID_CREDENTIALS')
    assert.equal((await failLogin(auth, 'missing@example.com')).code, 'ACCOUNT_TEMPORARILY_LOCKED')

    time.advance(15 * 60 * 1000)
    const recovered = await auth.users.login({ email: 'ada@example.com', password: PASSWORD })
    assert.equal(recovered.user.email, 'ada@example.com')
    assert.equal((await auth.sessions.listForUser(created.user.id)).length, 2)
  } finally {
    await auth.close()
  }
})

test('a successful login clears the window and an old window decays', async () => {
  const time = clock()
  const auth = open({ now: () => time.now() })
  try {
    await auth.users.signup(signupInput())
    assert.equal((await failLogin(auth, 'ada@example.com')).code, 'INVALID_CREDENTIALS')
    assert.equal((await failLogin(auth, 'ada@example.com')).code, 'INVALID_CREDENTIALS')
    const session = await auth.users.login({ email: 'ada@example.com', password: PASSWORD })
    assert.ok(session.accessToken)
    assert.equal((await failLogin(auth, 'ada@example.com')).code, 'INVALID_CREDENTIALS')
    assert.equal((await failLogin(auth, 'ada@example.com')).code, 'INVALID_CREDENTIALS')
    assert.equal((await failLogin(auth, 'ada@example.com')).code, 'ACCOUNT_TEMPORARILY_LOCKED')
  } finally {
    await auth.close()
  }

  const decay = open({ now: () => time.now() })
  try {
    await decay.users.signup(signupInput('decay@example.com'))
    assert.equal((await failLogin(decay, 'decay@example.com')).code, 'INVALID_CREDENTIALS')
    assert.equal((await failLogin(decay, 'decay@example.com')).code, 'INVALID_CREDENTIALS')
    time.advance(15 * 60 * 1000 + 1)
    assert.equal((await failLogin(decay, 'decay@example.com')).code, 'INVALID_CREDENTIALS')
    assert.equal((await failLogin(decay, 'decay@example.com')).code, 'INVALID_CREDENTIALS')
    assert.equal((await failLogin(decay, 'decay@example.com')).code, 'ACCOUNT_TEMPORARILY_LOCKED')
  } finally {
    await decay.close()
  }
})

test('a client IP lock blocks a different email from that address', async () => {
  const auth = open({ loginAbuse: { maxFailures: 2, windowMinutes: 15 } })
  const handler = createAuthvoraHandler({ authvora: auth, trustProxy: true })
  try {
    await auth.users.signup(signupInput('ada@example.com'))
    await auth.users.signup(signupInput('grace@example.com'))
    const context = { ip: '203.0.113.10' }
    assert.equal((await failLogin(auth, 'ada@example.com', context)).code, 'INVALID_CREDENTIALS')
    const locked = await failLogin(auth, 'grace@example.com', context)
    assert.equal(locked.code, 'ACCOUNT_TEMPORARILY_LOCKED')
    const blocked = await rejected(auth.users.login({ email: 'ada@example.com', password: PASSWORD }, context))
    assert.equal(blocked.code, 'ACCOUNT_TEMPORARILY_LOCKED')
    const otherAddress = await auth.users.login({ email: 'ada@example.com', password: PASSWORD }, { ip: '203.0.113.11' })
    assert.ok(otherAddress.accessToken)

    const httpLocked = await post(handler, '/v1/login', { email: 'grace@example.com', password: 'wrong-password' }, {
      'x-forwarded-for': '203.0.113.10, 10.0.0.1',
    })
    assert.equal(httpLocked.status, 429)
    const body = await httpLocked.json()
    assert.equal(body.code, 'ACCOUNT_TEMPORARILY_LOCKED')
    assert.equal(typeof body.retryAfterSeconds, 'number')
    assert.ok(body.retryAfterSeconds >= 1 && body.retryAfterSeconds <= 900)
    assert.equal(httpLocked.headers.get('retry-after'), String(body.retryAfterSeconds))

    const seen = await post(handler, '/v1/login', { email: 'ada@example.com', password: PASSWORD }, {
      'x-forwarded-for': '198.51.100.20, 10.0.0.1',
    })
    assert.equal(seen.status, 200)
    const seenBody = await seen.json()
    const rows = await auth.sessions.listForUser(seenBody.user.id)
    assert.equal(rows.some((row) => row.ip === '198.51.100.20'), true)

    const ignored = createAuthvoraHandler({ authvora: auth })
    const spoofed = await post(ignored, '/v1/login', { email: 'spoof@example.com', password: 'wrong-password' }, {
      'x-forwarded-for': '203.0.113.10, 10.0.0.1',
    })
    assert.equal(spoofed.status, 401)
    assert.equal((await spoofed.json()).code, 'INVALID_CREDENTIALS')
    const plain = await post(ignored, '/v1/login', { email: 'ada@example.com', password: PASSWORD }, {
      'x-forwarded-for': '203.0.113.50, 10.0.0.1',
    })
    assert.equal(plain.status, 200)
    const plainBody = await plain.json()
    const plainRows = await auth.sessions.listForUser(plainBody.user.id)
    assert.equal(defined(plainRows.find((row) => row.id === plainBody.sessionId)).ip, null)
  } finally {
    await auth.close()
  }
})

test('the feature off does not lock, and doctor warns outside test mode', async () => {
  const auth = open({ features: [] })
  try {
    await auth.users.signup(signupInput())
    for (let attempt = 0; attempt < 6; attempt += 1) {
      assert.equal((await failLogin(auth, 'ada@example.com')).code, 'INVALID_CREDENTIALS')
    }
    const session = await auth.users.login({ email: 'ada@example.com', password: PASSWORD })
    assert.ok(session.accessToken)
  } finally {
    await auth.close()
  }

  const development = open({
    features: [],
    mode: 'development',
    jwtSecret: STRONG,
    bcryptCost: 12,
    autoMigrate: true,
  })
  try {
    const doctor = await development.doctor()
    assert.equal(doctor.ok, true)
    assert.ok(doctor.warnings.includes('LOGIN_ABUSE_DISABLED'))
  } finally {
    await development.close()
  }

  const enabled = open({ mode: 'development', jwtSecret: STRONG, bcryptCost: 12 })
  try {
    const doctor = await enabled.doctor()
    assert.equal(doctor.warnings.includes('LOGIN_ABUSE_DISABLED'), false)
    assert.equal(requireRecord(doctor.config).loginAbuseMaxFailures, 3)
    assert.equal(requireRecord(doctor.config).loginAbuseWindowMinutes, 15)
    assert.equal(requireRecord(doctor.config).hasCaptchaVerify, false)
  } finally {
    await enabled.close()
  }
})

test('captchaVerify runs before signup, login, and email OTP request', async () => {
  const calls: CaptchaVerifyInput[] = []
  const auth = open({
    hooks: {
      captchaVerify: (input) => {
        calls.push(input)
        return input.token === 'ok'
      },
    },
  })
  try {
    const denied = await rejected(auth.users.signup(signupInput(), { captchaToken: 'no' }))
    assert.equal(denied.code, 'INVALID_INPUT')
    assert.equal(await auth.users.get(''), null)
    assert.equal(calls[0].action, 'signup')
    assert.equal(calls[0].token, 'no')
    const created = await auth.users.signup(signupInput(), { captchaToken: 'ok', ip: '198.51.100.4' })
    assert.equal(created.user.email, 'ada@example.com')
    assert.equal(defined(calls.at(-1)).ip, '198.51.100.4')

    const loginDenied = await rejected(auth.users.login({ email: 'ada@example.com', password: PASSWORD }, { captchaToken: 'no' }))
    assert.equal(loginDenied.code, 'INVALID_INPUT')
  } finally {
    await auth.close()
  }

  const mailer = createFakeMailer()
  const otp = open({
    features: ['email-otp', 'login-abuse-protection'],
    loginMethods: ['password', 'email_otp'],
    hooks: {
      sendMail: (message) => mailer.sendMail(message),
      captchaVerify: (input) => input.action !== 'otp',
    },
  })
  try {
    await otp.users.signup(signupInput('otp@example.com'))
    const requested = await rejected(otp.emailOtp.request('otp@example.com', { captchaToken: 'no' }))
    assert.equal(requested.code, 'INVALID_INPUT')
    assert.equal(mailer.messages.length, 0)
  } finally {
    await otp.close()
  }
})

test('password reset and email OTP stay generic and stop sending when locked', async () => {
  const mailer = createFakeMailer()
  const auth = open({
    features: ['password-reset', 'login-abuse-protection'],
    loginAbuse: { maxFailures: 2, windowMinutes: 15 },
    hooks: { sendMail: (message) => mailer.sendMail(message) },
  })
  try {
    await auth.users.signup(signupInput())
    await auth.users.signup(signupInput('grace@example.com'))
    const first = await auth.password.requestReset('ada@example.com', { ip: '192.0.2.8' })
    const second = await auth.password.requestReset('grace@example.com', { ip: '192.0.2.8' })
    const unknown = await auth.password.requestReset('missing@example.com', { ip: '192.0.2.9' })
    assert.equal(first.message, RESET_MESSAGE)
    assert.equal(second.message, RESET_MESSAGE)
    assert.equal(unknown.message, RESET_MESSAGE)
    assert.equal(mailer.messages.filter((message) => message.type === 'password_reset').length, 1)
  } finally {
    await auth.close()
  }

  const otpMail = createFakeMailer()
  const time = clock()
  const otp = open({
    features: ['email-otp', 'login-abuse-protection'],
    loginMethods: ['password', 'email_otp'],
    loginAbuse: { maxFailures: 3, windowMinutes: 15 },
    now: () => time.now(),
    hooks: { sendMail: (message) => otpMail.sendMail(message) },
  })
  try {
    await otp.users.signup(signupInput('otp@example.com'))
    const requested = await otp.emailOtp.request('otp@example.com')
    assert.equal(requested.message, OTP_MESSAGE)
    assert.equal(otpMail.messages.length, 1)
    const code = otpMail.messages[0].data.token
    const wrong = code === '000000' ? '000001' : '000000'
    assert.equal((await rejected(otp.emailOtp.verify({ email: 'otp@example.com', code: wrong }))).code, 'EMAIL_OTP_INVALID')
    const limited = await rejected(otp.emailOtp.verify({ email: 'otp@example.com', code: wrong }))
    assert.equal(limited.code, 'RATE_LIMITED')
    assert.equal(limited.httpStatus, 429)
    const matched = await rejected(otp.emailOtp.verify({ email: 'otp@example.com', code }))
    assert.equal(matched.code, 'RATE_LIMITED')
    const flooded = await otp.emailOtp.request('otp@example.com')
    assert.equal(flooded.message, OTP_MESSAGE)
    assert.equal(otpMail.messages.length, 1)

    time.advance(15 * 60 * 1000)
    await otp.emailOtp.request('otp@example.com')
    assert.equal(otpMail.messages.length, 2)
    const fresh = otpMail.messages[1].data.token
    const session = await otp.emailOtp.verify({ email: 'otp@example.com', code: fresh })
    assert.equal(session.user.email, 'otp@example.com')
  } finally {
    await otp.close()
  }
})

test('TOTP verify counts toward the otp lock', async () => {
  const time = clock()
  const auth = open({
    features: ['totp', 'login-abuse-protection'],
    secondFactors: ['totp'],
    totpPolicy: 'optional',
    totpPepper: PEPPER,
    loginAbuse: { maxFailures: 2, windowMinutes: 15 },
    now: () => time.now(),
  })
  try {
    const created = await auth.users.signup(signupInput())
    const started = await auth.totp.enrollBegin({ accessToken: created.accessToken })
    await auth.totp.enrollConfirm({ accessToken: created.accessToken, code: totpCode(started.secret, time.now()) })
    const challenged = await rejected(auth.users.login({ email: 'ada@example.com', password: PASSWORD }))
    assert.equal(challenged.code, 'MFA_REQUIRED')
    const bad = wrongCode(started.secret, time.now())
    const first = await rejected(auth.totp.verify({ mfaToken: present(challenged.details.mfaToken), code: bad }))
    assert.equal(first.code, 'TOTP_INVALID')
    const second = await rejected(auth.totp.verify({ mfaToken: present(challenged.details.mfaToken), code: bad }))
    assert.equal(second.code, 'RATE_LIMITED')
    const right = await rejected(auth.totp.verify({ mfaToken: present(challenged.details.mfaToken), code: totpCode(started.secret, time.now()) }))
    assert.equal(right.code, 'RATE_LIMITED')
    assert.equal('accessToken' in right, false)
  } finally {
    await auth.close()
  }
})

test('a successful login clears the email key and keeps the client IP count', async () => {
  const auth = open({ loginAbuse: { maxFailures: 3, windowMinutes: 15 } })
  try {
    await auth.users.signup(signupInput('ada@example.com'))
    await auth.users.signup(signupInput('grace@example.com'))
    const ip = { ip: '203.0.113.50' }
    assert.equal((await failLogin(auth, 'ada@example.com', ip)).code, 'INVALID_CREDENTIALS')
    const session = await auth.users.login({ email: 'ada@example.com', password: PASSWORD }, ip)
    assert.ok(session.accessToken)
    assert.equal((await failLogin(auth, 'ada@example.com', ip)).code, 'INVALID_CREDENTIALS')
    assert.equal((await failLogin(auth, 'grace@example.com', ip)).code, 'ACCOUNT_TEMPORARILY_LOCKED')
  } finally {
    await auth.close()
  }
})

test('an expired email OTP verify counts toward the lock', async () => {
  const time = clock()
  const mailer = createFakeMailer()
  const otp = open({
    features: ['email-otp', 'login-abuse-protection'],
    loginMethods: ['password', 'email_otp'],
    loginAbuse: { maxFailures: 3, windowMinutes: 15 },
    now: () => time.now(),
    hooks: { sendMail: (message) => mailer.sendMail(message) },
  })
  try {
    await otp.users.signup(signupInput('otp@example.com'))
    await otp.emailOtp.request('otp@example.com')
    time.advance(5 * 60 * 1000 + 1)
    const expired = await rejected(otp.emailOtp.verify({ email: 'otp@example.com', code: '000000' }))
    assert.equal(expired.code, 'EMAIL_OTP_EXPIRED')
    const limited = await rejected(otp.emailOtp.verify({ email: 'otp@example.com', code: '000000' }))
    assert.equal(limited.code, 'RATE_LIMITED')
    assert.equal(limited.httpStatus, 429)
  } finally {
    await otp.close()
  }
})

test('cookie mode rejects a missing CSRF header and bearer mode does not', async () => {
  const cookieAuth = open({ authMode: 'cookie', features: [] })
  const cookies = createAuthvoraHandler({ authvora: cookieAuth })
  try {
    const denied = await post(cookies, '/v1/signup', signupInput('cookie@example.com'))
    assert.equal(denied.status, 403)
    assert.equal((await denied.json()).code, 'CSRF_FAILED')
    const blank = await post(cookies, '/v1/signup', signupInput('cookie@example.com'), { 'x-authvora-csrf': '   ' })
    assert.equal(blank.status, 403)
    assert.equal((await blank.json()).code, 'CSRF_FAILED')
    const methods = await cookies(new Request('http://127.0.0.1/v1/login-methods'))
    assert.equal(methods.status, 200)
    const signup = await post(cookies, '/v1/signup', signupInput('cookie@example.com'), { 'x-authvora-csrf': '1' })
    assert.equal(signup.status, 201)
    const body = await signup.json()
    assert.equal(body.accessToken, undefined)
    assert.equal(body.refreshToken, undefined)
    assert.equal(body.user.email, 'cookie@example.com')
  } finally {
    await cookieAuth.close()
  }

  const bearerAuth = open({ authMode: 'bearer', features: [] })
  const bearer = createAuthvoraHandler({ authvora: bearerAuth })
  try {
    const signup = await post(bearer, '/v1/signup', signupInput('bearer@example.com'))
    assert.equal(signup.status, 201)
    const created = await signup.json()
    assert.equal(typeof created.accessToken, 'string')
    const login = await post(bearer, '/v1/login', { email: 'bearer@example.com', password: 'wrong-password' })
    assert.equal(login.status, 401)
    assert.equal((await login.json()).code, 'INVALID_CREDENTIALS')
  } finally {
    await bearerAuth.close()
  }

  const bothAuth = open({ authMode: 'both', features: [] })
  const both = createAuthvoraHandler({ authvora: bothAuth })
  try {
    const denied = await post(both, '/v1/signup', signupInput('both@example.com'))
    assert.equal(denied.status, 403)
    assert.equal((await denied.json()).code, 'CSRF_FAILED')
    const signup = await post(both, '/v1/signup', signupInput('both@example.com'), { authorization: 'Bearer host-token' })
    assert.equal(signup.status, 201)
    const created = await signup.json()
    assert.equal(typeof created.accessToken, 'string')
    assert.ok(signup.headers.getSetCookie().some((line) => line.startsWith('authvora_access=')))
  } finally {
    await bothAuth.close()
  }
})
