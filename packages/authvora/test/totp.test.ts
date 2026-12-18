import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import test from 'node:test'
import { createAuthvoraHandler } from 'authvora/http'
import { createAuthvora, type AuthvoraConfigInput, type AuthvoraEvent, type SignupInput } from 'authvora/server'
import { totpCode } from 'authvora/testing'
import { rejected, present, defined } from './support.ts'

for (const key of Object.keys(process.env)) {
  if (/^AUTHVORA_(GOOGLE|FACEBOOK|GITHUB|APPLE|OAUTH|TOTP|WEBAUTHN|EMAIL_OTP|PUBLIC|LOG|MCP)_/.test(key)) delete process.env[key]
}

const SECRET = 'test-secret-test-secret-test-secret'
const STRONG = 'production-jwt-secret-with-entropy-01'
const PEPPER = 'totp-pepper-totp-pepper-totp-pepper-01'
const PASSWORD = 'Password1'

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

function open(overrides: Partial<AuthvoraConfigInput> = {}) {
  return createAuthvora({
    storage: { databaseUrl: 'sqlite::memory:' },
    features: ['totp'],
    featureEnv: null,
    mode: 'test',
    loginMethods: ['password'],
    secondFactors: ['totp'],
    totpPolicy: 'optional',
    totpPepper: PEPPER,
    jwtSecret: SECRET,
    autoMigrate: true,
    bcryptCost: 4,
    authMode: 'bearer',
    requireAcceptedTerms: true,
    signupMode: 'open',
    oauth: {},
    webauthn: {},
    ...overrides,
  } as AuthvoraConfigInput)
}

function signupInput(email = 'ada@example.com'): SignupInput {
  return { email, password: PASSWORD, acceptedTermsAndPrivacy: true }
}

function claimsOf(token: string) {
  return JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString('utf8'))
}

function wrongCode(secret: string, now: Date) {
  const banned = new Set([-1, 0, 1].map((step) => totpCode(secret, now, step)))
  for (let value = 0; value < 1_000_000; value += 1) {
    const candidate = String(value).padStart(6, '0')
    if (!banned.has(candidate)) return candidate
  }
  return '000000'
}


test('enrollment stores ciphertext and hashed recovery codes, then login requires TOTP', async () => {
  const time = clock()
  const logs: string[] = []
  const events: AuthvoraEvent[] = []
  const original = console.log
  console.log = (...args) => {
    logs.push(args.map((item) => String(item)).join(' '))
  }
  const dir = mkdtempSync(path.join(tmpdir(), 'authvora-totp-'))
  const databaseUrl = `sqlite:${path.join(dir, 'auth.sqlite')}`
  const auth = open({
    storage: { databaseUrl },
    now: () => time.now(),
    hooks: {
      onEvent: (event) => {
        events.push(event)
      },
    },
  })
  let secret = ''
  let recoveryCodes: string[] = []
  try {
    const created = await auth.users.signup(signupInput('grace@example.com'))
    const replaced = await auth.totp.enrollBegin({ accessToken: created.accessToken })
    const started = await auth.totp.enrollBegin({ accessToken: created.accessToken })
    assert.notEqual(started.secret, replaced.secret)
    const stale = await rejected(auth.totp.enrollConfirm({ accessToken: created.accessToken, code: totpCode(replaced.secret, time.now()) }))
    assert.equal(stale.code, 'TOTP_INVALID')
    const enrolled = await auth.totp.enrollConfirm({ accessToken: created.accessToken, code: totpCode(started.secret, time.now()) })
    assert.equal(enrolled.recoveryCodes.length, 8)
    assert.match(started.secret, /^[A-Z2-7]+$/)
    assert.equal(started.otpauthUri.includes(started.secret), true)
    assert.equal(started.otpauthUri.includes('digits=6'), true)
    assert.equal(started.otpauthUri.includes('period=30'), true)
    secret = started.secret
    recoveryCodes = enrolled.recoveryCodes
    const duplicate = await rejected(auth.totp.enrollBegin({ accessToken: created.accessToken }))
    assert.equal(duplicate.code, 'INVALID_INPUT')
    await auth.sessions.logout(created.accessToken)
    const handler = createAuthvoraHandler({ authvora: auth })
    const login = await handler(
      new Request('http://127.0.0.1/v1/login', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ email: 'grace@example.com', password: PASSWORD }),
      }),
    )
    assert.equal(login.status, 401)
    const challenged = await login.json()
    assert.equal(challenged.code, 'MFA_REQUIRED')
    assert.equal(challenged.totpRequired, true)
    assert.equal(challenged.enrollmentRequired, false)
    assert.equal(challenged.accessToken, undefined)
    assert.equal(typeof challenged.mfaToken, 'string')
    const skipped = await handler(
      new Request('http://127.0.0.1/v1/verify', {
        method: 'POST',
        headers: { authorization: `Bearer ${challenged.mfaToken}`, 'content-type': 'application/json' },
        body: '{}',
      }),
    )
    assert.equal(skipped.status, 401)
    const wrong = await handler(
      new Request('http://127.0.0.1/v1/mfa/totp/verify', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ mfaToken: challenged.mfaToken, code: wrongCode(secret, time.now()) }),
      }),
    )
    assert.equal(wrong.status, 401)
    assert.equal((await wrong.json()).code, 'TOTP_INVALID')
    const verified = await handler(
      new Request('http://127.0.0.1/v1/mfa/totp/verify', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ mfaToken: challenged.mfaToken, code: totpCode(secret, time.now(), 1) }),
      }),
    )
    assert.equal(verified.status, 200)
    const session = await verified.json()
    assert.deepEqual(claimsOf(session.accessToken).amr, ['password', 'totp'])
    const outsideLogin = await handler(
      new Request('http://127.0.0.1/v1/login', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ email: 'grace@example.com', password: PASSWORD }),
      }),
    )
    const outside = await outsideLogin.json()
    const tooFar = await handler(
      new Request('http://127.0.0.1/v1/mfa/totp/verify', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ mfaToken: outside.mfaToken, code: totpCode(secret, time.now(), 2) }),
      }),
    )
    assert.equal(tooFar.status, 401)
    assert.equal((await tooFar.json()).code, 'TOTP_INVALID')
    assert.equal(events.some((event) => event.event === 'totp.enrolled'), true)
    assert.equal(events.some((event) => event.event === 'mfa.challenged'), true)
    assert.equal(events.some((event) => event.event === 'mfa.verified'), true)
    const encoded = JSON.stringify(events)
    assert.equal(encoded.includes(secret), false)
    assert.equal(encoded.includes(challenged.mfaToken), false)
    assert.equal(encoded.includes(recoveryCodes[0]), false)
    assert.equal(logs.some((line) => line.includes(secret) || line.includes(recoveryCodes[0]) || line.includes(challenged.mfaToken)), false)
  } finally {
    console.log = original
    await auth.close()
    const db = new DatabaseSync(databaseUrl.slice('sqlite:'.length))
    try {
      const row = db.prepare('SELECT secret_ciphertext FROM authvora_totp_secrets WHERE status = ?').get('active')
      assert.equal(typeof defined(row).secret_ciphertext, 'string')
      assert.equal(present(defined(row).secret_ciphertext).includes(secret), false)
      const hashes = db.prepare('SELECT code_hash, used_at FROM authvora_totp_recovery_codes').all()
      assert.equal(hashes.length, 8)
      const normalized = recoveryCodes[0].replace(/-/g, '')
      assert.equal(hashes.some((item) => item.code_hash === sha256(normalized)), true)
      assert.equal(JSON.stringify(hashes).includes(recoveryCodes[0]), false)
      assert.equal(JSON.stringify(hashes).includes(normalized), false)
    } finally {
      db.close()
      rmSync(dir, { recursive: true, force: true })
    }
  }
})

test('required TOTP cannot be skipped, recovery codes are single use, and disable revokes sessions', async () => {
  const time = clock()
  const auth = open({ totpPolicy: 'required', now: () => time.now() })
  try {
    const handler = createAuthvoraHandler({ authvora: auth })
    const signup = await handler(
      new Request('http://127.0.0.1/v1/signup', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(signupInput()),
      }),
    )
    assert.equal(signup.status, 401)
    const pending = await signup.json()
    assert.equal(pending.enrollmentRequired, true)
    assert.equal(pending.accessToken, undefined)
    const asAccess = await handler(
      new Request('http://127.0.0.1/v1/verify', {
        method: 'POST',
        headers: { authorization: `Bearer ${pending.mfaToken}`, 'content-type': 'application/json' },
        body: '{}',
      }),
    )
    assert.equal(asAccess.status, 401)
    const skipped = await handler(
      new Request('http://127.0.0.1/v1/mfa/totp/verify', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ mfaToken: pending.mfaToken, code: '000000' }),
      }),
    )
    assert.equal(skipped.status, 401)
    assert.equal((await skipped.json()).code, 'TOTP_INVALID')
    const started = await auth.totp.enrollBegin({ mfaToken: pending.mfaToken })
    const confirmed = await auth.totp.enrollConfirm({ mfaToken: pending.mfaToken, code: totpCode(started.secret, time.now(), -1) })
    assert.equal(confirmed.recoveryCodes.length, 8)
    assert.equal(typeof defined(confirmed.session).accessToken, 'string')
    assert.deepEqual(claimsOf(defined(confirmed.session).accessToken).amr, ['password', 'totp'])
    await auth.sessions.logout(defined(confirmed.session).accessToken)

    const login = await rejected(auth.users.login({ email: 'ada@example.com', password: PASSWORD }))
    assert.equal(login.code, 'MFA_REQUIRED')
    const recovered = await auth.totp.verify({ mfaToken: present(login.details.mfaToken), recoveryCode: confirmed.recoveryCodes[0].toLowerCase() })
    assert.equal(recovered.user.email, 'ada@example.com')
    const again = await rejected(auth.users.login({ email: 'ada@example.com', password: PASSWORD }))
    const reused = await rejected(auth.totp.verify({ mfaToken: present(again.details.mfaToken), recoveryCode: confirmed.recoveryCodes[0] }))
    assert.equal(reused.code, 'TOTP_INVALID')
    const lockLogin = await rejected(auth.users.login({ email: 'ada@example.com', password: PASSWORD }))
    for (let attempt = 0; attempt < 5; attempt += 1) {
      const failed = await rejected(auth.totp.verify({ mfaToken: present(lockLogin.details.mfaToken), code: wrongCode(started.secret, time.now()) }))
      assert.equal(failed.code, 'TOTP_INVALID')
    }
    const locked = await rejected(auth.totp.verify({ mfaToken: present(lockLogin.details.mfaToken), code: totpCode(started.secret, time.now()) }))
    assert.equal(locked.code, 'TOTP_INVALID')

    const fresh = await rejected(auth.users.login({ email: 'ada@example.com', password: PASSWORD }))
    const session = await auth.totp.verify({ mfaToken: present(fresh.details.mfaToken), code: totpCode(started.secret, time.now()) })
    const nextCodes = await auth.totp.regenerate({ accessToken: session.accessToken, code: totpCode(started.secret, time.now()) })
    assert.equal(nextCodes.recoveryCodes.length, 8)
    await auth.sessions.logout(session.accessToken)
    const afterRegen = await rejected(auth.users.login({ email: 'ada@example.com', password: PASSWORD }))
    const oldCode = await rejected(auth.totp.verify({ mfaToken: present(afterRegen.details.mfaToken), recoveryCode: confirmed.recoveryCodes[1] }))
    assert.equal(oldCode.code, 'TOTP_INVALID')
    const sessionAfter = await auth.totp.verify({ mfaToken: present(afterRegen.details.mfaToken), recoveryCode: nextCodes.recoveryCodes[0] })
    await auth.totp.disable({ accessToken: sessionAfter.accessToken, password: PASSWORD })
    const revoked = await rejected(auth.sessions.refresh(sessionAfter.refreshToken))
    assert.equal(revoked.code, 'SESSION_REVOKED')
    const plain = await rejected(auth.users.login({ email: 'ada@example.com', password: PASSWORD }))
    assert.equal(plain.code, 'MFA_REQUIRED')
    assert.equal(plain.details.enrollmentRequired, true)
  } finally {
    await auth.close()
  }
})

test('optional policy without a secret issues a session and policy off hides enrollment', async () => {
  const optional = open()
  try {
    const created = await optional.users.signup(signupInput())
    assert.equal(typeof created.accessToken, 'string')
    assert.equal(optional.loginMethods.get().secondFactors.includes('totp'), true)
    assert.equal(optional.loginMethods.get().totpPolicy, 'optional')
  } finally {
    await optional.close()
  }

  const off = open({ totpPolicy: 'off' })
  try {
    const handler = createAuthvoraHandler({ authvora: off })
    const created = await off.users.signup(signupInput('off@example.com'))
    assert.equal(typeof created.accessToken, 'string')
    const enroll = await handler(
      new Request('http://127.0.0.1/v1/mfa/totp/enroll/begin', {
        method: 'POST',
        headers: { authorization: `Bearer ${created.accessToken}`, 'content-type': 'application/json' },
        body: '{}',
      }),
    )
    assert.equal(enroll.status, 404)
    assert.equal((await enroll.json()).code, 'FEATURE_DISABLED')
  } finally {
    await off.close()
  }

  const unlisted = open({ secondFactors: [], totpPolicy: 'off' })
  try {
    const report = await unlisted.doctor()
    assert.equal(report.checks.some((check) => check.code === 'TOTP_FACTOR_UNLISTED'), true)
  } finally {
    await unlisted.close()
  }
})

test('production doctor rejects a missing or weak TOTP pepper and redaction omits it', async () => {
  const missing = open({
    mode: 'production',
    jwtSecret: STRONG,
    bcryptCost: 12,
    totpPepper: undefined,
    secondFactors: ['totp'],
    totpPolicy: 'optional',
  })
  try {
    const report = await missing.doctor()
    assert.equal(report.ok, false)
    assert.equal(report.checks.some((check) => check.code === 'TOTP_PEPPER_MISSING' && check.severity === 'error'), true)
    assert.equal(missing.redactedConfig().hasTotpPepper, false)
    assert.equal(JSON.stringify(missing.redactedConfig()).includes(PEPPER), false)
  } finally {
    await missing.close()
  }

  const weak = open({
    mode: 'production',
    jwtSecret: STRONG,
    bcryptCost: 12,
    totpPepper: 'pepper-pepper-pepper-pepper-pepper',
  })
  try {
    const report = await weak.doctor()
    assert.equal(report.ok, false)
    assert.equal(report.checks.some((check) => check.code === 'TOTP_PEPPER_WEAK'), true)
  } finally {
    await weak.close()
  }

  const development = open({
    mode: 'development',
    jwtSecret: STRONG,
    bcryptCost: 12,
    totpPepper: undefined,
  })
  try {
    const report = await development.doctor()
    assert.equal(report.ok, true)
    assert.equal(report.checks.some((check) => check.code === 'TOTP_PEPPER_MISSING' && check.severity === 'warning'), true)
  } finally {
    await development.close()
  }
})
