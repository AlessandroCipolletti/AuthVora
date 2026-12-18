import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import test from 'node:test'
import { createAuthvoraHandler } from 'authvora/http'
import { createAuthvora, AuthvoraError, type AuthvoraConfigInput, type AuthvoraEvent } from 'authvora/server'
import { createFakeWebAuthn, totpCode } from 'authvora/testing'
import { defined, issuedSession, present, rejected } from './support.ts'

for (const key of Object.keys(process.env)) {
  if (/^AUTHVORA_(GOOGLE|FACEBOOK|GITHUB|APPLE|OAUTH|TOTP|WEBAUTHN|EMAIL_OTP|PUBLIC|LOG|MCP)_/.test(key)) delete process.env[key]
}

const SECRET = 'test-secret-test-secret-test-secret'
const STRONG = 'production-jwt-secret-with-entropy-01'
const PEPPER = 'totp-pepper-totp-pepper-totp-pepper-01'
const PASSWORD = 'Password1'
const ORIGIN = 'https://app.example'
const RP_ID = 'app.example'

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
    features: ['passkeys'],
    featureEnv: null,
    mode: 'test',
    loginMethods: ['passkey'],
    secondFactors: [],
    totpPolicy: 'off',
    jwtSecret: SECRET,
    autoMigrate: true,
    bcryptCost: 4,
    authMode: 'bearer',
    requireAcceptedTerms: true,
    signupMode: 'open',
    oauth: {},
    webauthn: { rpId: RP_ID, origin: ORIGIN },
    ...overrides,
  } as AuthvoraConfigInput)
}

function claimsOf(token: string) {
  return JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString('utf8'))
}


function jsonRequest(pathname: string, body: unknown, { method = 'POST', token, headers = {} }: { method?: string; token?: string; headers?: Record<string, string> } = {}) {
  return new Request(`http://127.0.0.1${pathname}`, {
    method,
    headers: {
      'content-type': 'application/json',
      ...(token ? { authorization: `Bearer ${token}` } : {}),
      ...headers,
    },
    body: method === 'GET' || method === 'HEAD' ? undefined : JSON.stringify(body ?? {}),
  })
}

test('passkey registration and authentication issue a session and reject the wrong origin or RP', async () => {
  const events: AuthvoraEvent[] = []
  const fake = createFakeWebAuthn({ origin: ORIGIN })
  const auth = open({
    hooks: {
      onEvent: (event) => {
        events.push(event)
      },
    },
  })
  try {
    assert.deepEqual(auth.loginMethods.get().methods, ['passkey'])
    const handler = createAuthvoraHandler({ authvora: auth })
    const begin = await handler(jsonRequest('/v1/passkeys/register/begin', {
      email: 'Ada@Example.com',
      acceptedTermsAndPrivacy: true,
      firstName: 'Ada',
    }))
    assert.equal(begin.status, 200)
    const options = await begin.json()
    assert.equal(options.rp.id, RP_ID)
    const created = await handler(jsonRequest('/v1/passkeys/register/finish', fake.register(options, { origin: 'https://evil.example' })))
    assert.equal(created.status, 400)
    assert.equal((await created.json()).code, 'WEBAUTHN_INVALID')

    const credential = fake.register(options)
    const registered = await handler(jsonRequest('/v1/passkeys/register/finish', credential))
    assert.equal(registered.status, 200)
    const session = await registered.json()
    assert.equal(session.user.email, 'ada@example.com')
    assert.equal(session.user.firstName, 'Ada')
    assert.equal(session.passkey.nickname, null)
    assert.deepEqual(claimsOf(session.accessToken).amr, ['passkey'])
    const replay = await handler(jsonRequest('/v1/passkeys/register/finish', credential))
    assert.equal(replay.status, 400)

    const authBegin = await handler(jsonRequest('/v1/passkeys/authenticate/begin', {}))
    const requestOptions = await authBegin.json()
    const wrongRp = await handler(jsonRequest('/v1/passkeys/authenticate/finish', fake.authenticate(requestOptions, { rpId: 'evil.test', credentialId: present(credential.id) })))
    assert.equal(wrongRp.status, 400)
    assert.equal((await wrongRp.json()).code, 'WEBAUTHN_INVALID')
    const assertion = fake.authenticate(requestOptions, { credentialId: present(credential.id) })
    const signedIn = await handler(jsonRequest('/v1/passkeys/authenticate/finish', assertion))
    assert.equal(signedIn.status, 200)
    const next = await signedIn.json()
    assert.equal(next.user.id, session.user.id)
    assert.deepEqual(claimsOf(next.accessToken).amr, ['passkey'])
    const reused = await handler(jsonRequest('/v1/passkeys/authenticate/finish', assertion))
    assert.equal(reused.status, 400)

    const listed = await handler(jsonRequest('/v1/passkeys', undefined, { method: 'GET', token: next.accessToken }))
    assert.equal(listed.status, 200)
    assert.equal((await listed.json()).passkeys.length, 1)
    assert.deepEqual(events.map((event) => event.event), ['user.created', 'passkey.registered', 'session.created', 'passkey.authenticated', 'session.created'])
    assert.equal(JSON.stringify(events).includes(session.accessToken), false)
  } finally {
    await auth.close()
  }
})

test('sign count must move forward and a passkey does not skip TOTP', async () => {
  const time = clock()
  const fake = createFakeWebAuthn({ origin: ORIGIN })
  const auth = open({
    now: () => time.now(),
    features: ['passkeys', 'totp'],
    loginMethods: ['passkey'],
    secondFactors: ['totp'],
    totpPolicy: 'optional',
    totpPepper: PEPPER,
  })
  try {
    const options = await auth.passkeys.registerBegin(undefined, { email: 'ada@example.com', acceptedTermsAndPrivacy: true })
    const registered = await auth.passkeys.registerFinish(undefined, fake.register(options))
    const firstOptions = await auth.passkeys.authenticateBegin(undefined)
    const first = issuedSession(await auth.passkeys.authenticateFinish(undefined, fake.authenticate(firstOptions, { signCount: 1 })))
    assert.equal(first.user.id, defined(registered.session).user.id)
    const staleOptions = await auth.passkeys.authenticateBegin(undefined)
    const backwards = await rejected(auth.passkeys.authenticateFinish(undefined, fake.authenticate(staleOptions, { signCount: 1 })))
    assert.equal(backwards.code, 'WEBAUTHN_INVALID')
    const forward = issuedSession(await auth.passkeys.authenticateFinish(undefined, fake.authenticate(staleOptions, { signCount: 2 })))
    assert.equal(forward.user.id, defined(registered.session).user.id)

    const started = await auth.totp.enrollBegin({ accessToken: forward.accessToken })
    await auth.totp.enrollConfirm({ accessToken: forward.accessToken, code: totpCode(started.secret, time.now()) })
    const gated = await auth.passkeys.authenticateBegin(undefined)
    const challenged = await rejected(auth.passkeys.authenticateFinish(undefined, fake.authenticate(gated, { signCount: 3 })))
    assert.equal(challenged.code, 'MFA_REQUIRED')
    assert.equal(challenged.details.totpRequired, true)
    assert.equal(challenged.details.enrollmentRequired, false)
    assert.equal(typeof challenged.details.mfaToken, 'string')
    const session = await auth.totp.verify({ mfaToken: present(challenged.details.mfaToken), code: totpCode(started.secret, time.now()) })
    assert.deepEqual(claimsOf(session.accessToken).amr, ['passkey', 'totp'])
  } finally {
    await auth.close()
  }
})

test('the last passkey stays, a linked passkey can be removed, and step-up does not mint a session', async () => {
  const fake = createFakeWebAuthn({ origin: ORIGIN })
  const auth = open({ loginMethods: ['password', 'passkey'] })
  try {
    const only = await auth.passkeys.registerBegin(undefined, { email: 'only@example.com', acceptedTermsAndPrivacy: true })
    const registered = await auth.passkeys.registerFinish(undefined, fake.register(only))
    const blocked = await rejected(auth.passkeys.remove(defined(registered.session).accessToken, registered.passkey.id))
    assert.equal(blocked.code, 'CANNOT_UNLINK_LAST_FACTOR')
    const still = await auth.passkeys.list(defined(registered.session).accessToken)
    assert.equal(still.passkeys.length, 1)

    const password = await auth.users.signup({
      email: 'ada@example.com',
      password: PASSWORD,
      acceptedTermsAndPrivacy: true,
    })
    const link = await auth.passkeys.registerBegin(password.accessToken, { nickname: 'Laptop' })
    const linked = await auth.passkeys.registerFinish(password.accessToken, { ...fake.register(link), nickname: 'Laptop' })
    assert.equal(linked.session, undefined)
    assert.equal(linked.passkey.nickname, 'Laptop')
    const stepOptions = await auth.passkeys.authenticateBegin(password.accessToken)
    const step = await auth.passkeys.authenticateFinish(password.accessToken, fake.authenticate(stepOptions))
    assert.deepEqual(step, { ok: true })
    const removed = await auth.passkeys.remove(password.accessToken, linked.passkey.id)
    assert.deepEqual(removed, { ok: true })
    const gone = await rejected(auth.passkeys.authenticateFinish(undefined, fake.authenticate(await auth.passkeys.authenticateBegin(undefined), { credentialId: linked.passkey.credentialId })))
    assert.equal(gone.code, 'WEBAUTHN_INVALID')

    const hidden = await auth.passkeys.authenticateBegin(undefined, { email: 'missing@example.com' })
    const allowCredentials = hidden.allowCredentials
    assert.ok(Array.isArray(allowCredentials))
    assert.equal(allowCredentials.length, 1)
    const hiddenCredential = allowCredentials[0]
    assert.ok(hiddenCredential && typeof hiddenCredential === 'object' && 'id' in hiddenCredential)
    assert.notEqual(hiddenCredential.id, registered.passkey.credentialId)
    const oracle = await rejected(auth.passkeys.authenticateFinish(undefined, fake.authenticate(hidden, { credentialId: registered.passkey.credentialId })))
    assert.equal(oracle.code, 'WEBAUTHN_INVALID')
    const hinted = await auth.passkeys.authenticateBegin(undefined, { email: 'only@example.com' })
    const hintedSession = issuedSession(await auth.passkeys.authenticateFinish(undefined, fake.authenticate(hinted)))
    assert.equal(hintedSession.user.email, 'only@example.com')
  } finally {
    await auth.close()
  }
})

test('passkeys stay disabled without a relying party and a mismatched production RP is rejected', async () => {
  assert.throws(
    () =>
      createAuthvora({
        storage: { databaseUrl: 'sqlite::memory:' },
        features: ['passkeys'],
        featureEnv: null,
        mode: 'production',
        loginMethods: ['passkey'],
        jwtSecret: STRONG,
        bcryptCost: 12,
        oauth: {},
        webauthn: { rpId: 'evil.test', origin: ORIGIN },
      }),
    (error: unknown) => error instanceof AuthvoraError && error.code === 'INVALID_CONFIG',
  )

  const missing = open({ webauthn: {}, loginMethods: ['password', 'passkey'] })
  try {
    assert.equal(missing.loginMethods.get().methods.includes('passkey'), false)
    const error = await rejected(missing.passkeys.authenticateBegin(undefined))
    assert.equal(error.code, 'LOGIN_METHOD_DISABLED')
    const report = await missing.doctor()
    assert.equal(report.ok, false)
    assert.equal(report.checks.some((check) => check.code === 'WEBAUTHN_RP_MISSING' && check.severity === 'error'), true)
  } finally {
    await missing.close()
  }

  const derived = open({
    mode: 'development',
    jwtSecret: STRONG,
    bcryptCost: 12,
    loginMethods: ['passkey'],
    webauthn: { publicBaseUrl: 'https://app.example.com' },
  })
  try {
    const report = await derived.doctor()
    assert.equal(report.ok, true)
    assert.equal(report.checks.some((check) => check.code === 'WEBAUTHN_RP_DERIVED' && check.severity === 'warning'), true)
    assert.equal(derived.redactedConfig().webauthnOrigin, 'https://app.example.com')
    assert.equal(derived.redactedConfig().webauthnRpId, 'example.com')
    assert.equal(derived.redactedConfig().webauthnDerived, true)
    assert.deepEqual(derived.loginMethods.get().methods, ['passkey'])
  } finally {
    await derived.close()
  }

  const time = clock()
  const fake = createFakeWebAuthn({ origin: ORIGIN })
  const expired = open({ now: () => time.now() })
  try {
    const options = await expired.passkeys.registerBegin(undefined, { email: 'late@example.com', acceptedTermsAndPrivacy: true })
    time.advance(5 * 60 * 1000)
    const error = await rejected(expired.passkeys.registerFinish(undefined, fake.register(options)))
    assert.equal(error.code, 'WEBAUTHN_INVALID')
  } finally {
    await expired.close()
  }

  const cookies = open({ authMode: 'cookie' })
  try {
    const handler = createAuthvoraHandler({ authvora: cookies })
    const denied = await handler(jsonRequest('/v1/passkeys/register/begin', { email: 'ada@example.com', acceptedTermsAndPrivacy: true }))
    assert.equal(denied.status, 403)
    assert.equal((await denied.json()).code, 'CSRF_FAILED')
  } finally {
    await cookies.close()
  }
})

test('an unlisted passkey feature warns and invite-only signup refuses a new passkey user', async () => {
  const auth = open({ loginMethods: ['password'] })
  try {
    const report = await auth.doctor()
    assert.equal(report.checks.some((check) => check.code === 'PASSKEY_METHOD_UNLISTED'), true)
    const error = await rejected(auth.passkeys.registerBegin(undefined, { email: 'ada@example.com', acceptedTermsAndPrivacy: true }))
    assert.equal(error.code, 'LOGIN_METHOD_DISABLED')
  } finally {
    await auth.close()
  }

  const invited = open({ signupMode: 'inviteOnly' })
  try {
    const error = await rejected(invited.passkeys.registerBegin(undefined, { email: 'ada@example.com', acceptedTermsAndPrivacy: true }))
    assert.equal(error.code, 'SIGNUP_INVITE_ONLY')
  } finally {
    await invited.close()
  }

  const dir = mkdtempSync(path.join(tmpdir(), 'authvora-passkey-'))
  const databaseUrl = `sqlite:${path.join(dir, 'auth.sqlite')}`
  const migrated = open({ storage: { databaseUrl }, autoMigrate: false })
  try {
    const changed = await migrated.migrate()
    assert.equal(changed.changed.includes('passkeys'), true)
    assert.equal(changed.migrated, true)
  } finally {
    await migrated.close()
    rmSync(dir, { recursive: true, force: true })
  }
})
