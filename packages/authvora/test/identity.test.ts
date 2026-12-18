import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import test from 'node:test'
import { createAuthvoraHandler } from 'authvora/http'
import { createAuthvora, AuthvoraError, type AuthvoraConfigInput, type SignupInput } from 'authvora/server'
import { createCookieJar } from 'authvora/testing'
import { rejected, type AuthHandler, present, defined } from './support.ts'

for (const key of Object.keys(process.env)) {
  if (/^AUTHVORA_(GOOGLE|FACEBOOK|GITHUB|APPLE|OAUTH|TOTP|WEBAUTHN|EMAIL_OTP|PUBLIC|LOG|MCP)_/.test(key)) delete process.env[key]
}

const SECRET = 'test-secret-test-secret-test-secret'
const PASSWORD = 'Password1'

function open(overrides: Partial<AuthvoraConfigInput> = {}) {
  return createAuthvora({
    storage: { databaseUrl: 'sqlite::memory:' },
    features: [],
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
    ...overrides,
  } as AuthvoraConfigInput)
}

function signupInput(email = 'ada@example.com', extra: Partial<SignupInput> = {}): SignupInput {
  return { email, password: PASSWORD, acceptedTermsAndPrivacy: true, firstName: 'Ada', ...extra }
}

function fileDatabase(): { dir: string; databaseUrl: string } {
  const dir = mkdtempSync(path.join(tmpdir(), 'authvora-id-'))
  return { dir, databaseUrl: `sqlite:${path.join(dir, 'auth.sqlite')}` }
}

function withFile<T>(databaseUrl: string, fn: (db: DatabaseSync) => T): T {
  const db = new DatabaseSync(databaseUrl.slice('sqlite:'.length))
  try {
    return fn(db)
  } finally {
    db.close()
  }
}

function claimsOf(token: string) {
  return JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString('utf8'))
}


function post(handler: AuthHandler, pathname: string, body: unknown, headers: Record<string, string> = {}, origin = 'http://127.0.0.1') {
  const method = pathname === '/v1/me' ? 'PATCH' : 'POST'
  return handler(
    new Request(`${origin}${pathname}`, {
      method,
      headers: { 'content-type': 'application/json', ...headers },
      body: JSON.stringify(body ?? {}),
    }),
  )
}

test('signup login verify refresh and logout', async () => {
  const events: string[] = []
  let created = 0
  let issued = 0
  const auth = open({
    hooks: {
      onUserCreated: () => {
        created += 1
      },
      onSessionIssued: (session) => {
        issued += 1
        assert.equal(session.hostField, 'desk')
        assert.equal(session.accessToken.includes('eyJ'), true)
      },
      enrichSession: () => ({ hostField: 'desk', accessToken: 'hidden' }),
      onEvent: (event) => {
        events.push(event.event)
        assert.equal(event.schemaVersion, 1)
        assert.equal(JSON.stringify(event).includes('eyJ'), false)
        assert.equal(JSON.stringify(event).includes(PASSWORD), false)
      },
    },
  })
  try {
    const session = await auth.users.signup(signupInput())
    assert.equal(session.user.email, 'ada@example.com')
    assert.equal(session.user.emailVerifiedAt, null)
    assert.equal(typeof session.user.termsAcceptedAt, 'string')
    assert.ok(session.user.termsAcceptedAt)
    assert.equal(session.user.firstName, 'Ada')
    assert.equal(session.tenantId, null)
    assert.equal(session.role, null)
    assert.equal(session.hostField, 'desk')
    assert.notEqual(session.accessToken, 'hidden')
    assert.equal(created, 1)
    assert.equal(issued, 1)
    assert.deepEqual(events, ['user.created', 'session.created'])

    const accessClaims = claimsOf(session.accessToken)
    const refreshClaims = claimsOf(session.refreshToken)
    assert.deepEqual(Object.keys(accessClaims).sort(), ['amr', 'exp', 'iat', 'jti', 'sid', 'sub', 'use'])
    assert.equal(accessClaims.use, 'access')
    assert.equal(accessClaims.sub, session.user.id)
    assert.equal(accessClaims.sid, session.sessionId)
    assert.deepEqual(accessClaims.amr, ['password'])
    assert.equal(JSON.stringify(accessClaims).includes('ada@example.com'), false)
    assert.equal(refreshClaims.use, 'refresh')
    assert.equal(refreshClaims.sid, session.sessionId)

    const listed = await auth.sessions.listForUser(session.user.id)
    assert.equal(listed.length, 1)
    assert.equal(listed[0].id, session.sessionId)
    assert.equal(JSON.stringify(listed).includes(session.refreshToken), false)

    const verified = await auth.sessions.verifyAccess(session.accessToken)
    assert.equal(verified.user.id, session.user.id)
    assert.equal(verified.sessionId, session.sessionId)

    const refreshed = await auth.sessions.refresh(session.refreshToken)
    assert.equal(refreshed.sessionId, session.sessionId)
    assert.notEqual(refreshed.refreshToken, session.refreshToken)
    assert.equal(events.at(-1), 'session.refreshed')
    const again = await auth.sessions.verifyAccess(session.accessToken)
    assert.equal(again.user.email, 'ada@example.com')

    const rotated = await auth.sessions.refresh(refreshed.refreshToken)
    const reused = await rejected(auth.sessions.refresh(refreshed.refreshToken))
    assert.equal(reused.code, 'SESSION_REVOKED')
    assert.equal(events.at(-1), 'session.revoked')
    const killed = await rejected(auth.sessions.refresh(rotated.refreshToken))
    assert.equal(killed.code, 'SESSION_REVOKED')

    const login = await auth.users.login({ email: 'Ada@Example.com', password: PASSWORD })
    assert.equal(created, 1)
    assert.notEqual(login.sessionId, session.sessionId)
    await auth.sessions.logout(login.accessToken)
    const afterLogout = await rejected(auth.sessions.refresh(login.refreshToken))
    assert.equal(afterLogout.code, 'SESSION_REVOKED')
    const verifyAfter = await rejected(auth.sessions.verifyAccess(login.accessToken))
    assert.equal(verifyAfter.code, 'SESSION_REVOKED')

    const profile = await auth.users.updateProfile(login.user.id, { lastName: 'Lovelace', preferredLanguage: 'en' })
    assert.equal(profile.lastName, 'Lovelace')
    assert.equal(profile.preferredLanguage, 'en')
    assert.equal(defined((await auth.users.get(login.user.id))).lastName, 'Lovelace')
    assert.equal(events.includes('user.updated'), true)
  } finally {
    await auth.close()
  }
})

test('login failures stay identical and weak or duplicate signup is rejected', async () => {
  const auth = open()
  try {
    const missing = await rejected(auth.users.login({ email: 'missing@example.com', password: PASSWORD }))
    await auth.users.signup(signupInput())
    const wrong = await rejected(auth.users.login({ email: 'ada@example.com', password: 'Password2' }))
    assert.equal(missing.code, 'INVALID_CREDENTIALS')
    assert.equal(wrong.code, missing.code)
    assert.equal(wrong.message, missing.message)
    assert.equal(JSON.stringify(wrong).includes(PASSWORD), false)

    const weak = await rejected(auth.users.signup(signupInput('weak@example.com', { password: 'nope' })))
    assert.equal(weak.code, 'PASSWORD_TOO_WEAK')
    assert.ok(Array.isArray(weak.details.missing) && weak.details.missing.includes('minLength'))
    const duplicate = await rejected(auth.users.signup(signupInput('ADA@example.com')))
    assert.equal(duplicate.code, 'EMAIL_IN_USE')
    const terms = await rejected(auth.users.signup(signupInput('terms@example.com', { acceptedTermsAndPrivacy: false })))
    assert.equal(terms.code, 'LEGAL_ACCEPTANCE_REQUIRED')
  } finally {
    await auth.close()
  }
})

test('disabled deleted and blacklisted accounts cannot sign in and stored tokens are hashes', async () => {
  const { dir, databaseUrl } = fileDatabase()
  const auth = open({ storage: { databaseUrl } })
  try {
    const disabled = await auth.users.signup(signupInput('disabled@example.com'))
    await auth.users.signup(signupInput('deleted@example.com'))
    await auth.users.signup(signupInput('blocked@example.com'))
    const access = disabled.accessToken
    await auth.close()

    withFile(databaseUrl, (db) => {
      const sessions = db.prepare('SELECT refresh_token_hash FROM authvora_sessions').all()
      const accesses = db.prepare('SELECT access_token_hash FROM authvora_session_accesses').all()
      const audits = db.prepare('SELECT metadata_json FROM authvora_audit_logs').all()
      const encoded = JSON.stringify({ sessions, accesses, audits })
      assert.equal(encoded.includes(disabled.refreshToken), false)
      assert.equal(encoded.includes(disabled.accessToken), false)
      assert.equal(encoded.includes(PASSWORD), false)
      assert.match(present(sessions[0].refresh_token_hash), /^[a-f0-9]{64}$/)
      assert.match(present(accesses[0].access_token_hash), /^[a-f0-9]{64}$/)
      db.prepare('UPDATE authvora_users SET disabled = 1 WHERE email = ?').run('disabled@example.com')
      db.prepare('UPDATE authvora_users SET deleted_at = ? WHERE email = ?').run('2026-01-01T00:00:00.000Z', 'deleted@example.com')
      db.prepare('UPDATE authvora_users SET blacklisted = 1 WHERE email = ?').run('blocked@example.com')
    })

    const next = open({ storage: { databaseUrl } })
    try {
      const wrong = await rejected(next.users.login({ email: 'disabled@example.com', password: 'Password2' }))
      assert.equal(wrong.code, 'INVALID_CREDENTIALS')
      for (const email of ['disabled@example.com', 'deleted@example.com', 'blocked@example.com']) {
        const error = await rejected(next.users.login({ email, password: PASSWORD }))
        assert.equal(error.code, 'ACCOUNT_DISABLED')
      }
      const verified = await rejected(next.sessions.verifyAccess(access))
      assert.equal(verified.code, 'ACCOUNT_DISABLED')
      const refreshed = await rejected(next.sessions.refresh(disabled.refreshToken))
      assert.equal(refreshed.code, 'ACCOUNT_DISABLED')
    } finally {
      await next.close()
    }
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('password change keeps limited history and revokes sessions', async () => {
  let now = Date.parse('2026-01-01T00:00:00.000Z')
  const { dir, databaseUrl } = fileDatabase()
  const auth = open({
    storage: { databaseUrl },
    passwordHistoryLimit: 1,
    now: () => new Date(now),
  })
  try {
    const session = await auth.users.signup(signupInput())
    now += 1000
    await auth.users.changePassword({ userId: session.user.id, currentPassword: PASSWORD, newPassword: 'Password2' })
    now += 1000
    await auth.users.changePassword({ userId: session.user.id, currentPassword: 'Password2', newPassword: 'Password3' })
    const old = await rejected(auth.users.login({ email: 'ada@example.com', password: PASSWORD }))
    assert.equal(old.code, 'INVALID_CREDENTIALS')
    const stale = await rejected(auth.sessions.refresh(session.refreshToken))
    assert.equal(stale.code, 'SESSION_REVOKED')
    const next = await auth.users.login({ email: 'ada@example.com', password: 'Password3' })
    assert.equal(next.user.id, session.user.id)
    await auth.close()
    withFile(databaseUrl, (db) => {
      const active = db.prepare('SELECT COUNT(*) AS count FROM authvora_user_passwords WHERE active = 1').get()
      const inactive = db.prepare('SELECT COUNT(*) AS count FROM authvora_user_passwords WHERE active = 0').get()
      assert.equal(Number(defined(active).count), 1)
      assert.equal(Number(defined(inactive).count), 1)
    })
  } finally {
    await auth.close()
    rmSync(dir, { recursive: true, force: true })
  }
})

test('access expiry refresh reuse and weak secrets', async () => {
  let now = Date.parse('2026-06-01T00:00:00.000Z')
  const auth = open({
    accessTtlSeconds: 60,
    refreshTtlSeconds: 120,
    now: () => new Date(now),
  })
  try {
    const session = await auth.users.signup(signupInput())
    now += 61_000
    const expired = await rejected(auth.sessions.verifyAccess(session.accessToken))
    assert.equal(expired.code, 'SESSION_EXPIRED')
    const refreshed = await auth.sessions.refresh(session.refreshToken)
    await auth.sessions.logout(session.accessToken)
    const stillValid = await auth.sessions.verifyAccess(refreshed.accessToken)
    assert.equal(stillValid.sessionId, refreshed.sessionId)
    now += 121_000
    const refreshExpired = await rejected(auth.sessions.refresh(refreshed.refreshToken))
    assert.equal(refreshExpired.code, 'SESSION_EXPIRED')

    const header = Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT' })).toString('base64url')
    const payload = Buffer.from(JSON.stringify({ sub: session.user.id, sid: session.sessionId, use: 'access', iat: 1, exp: 9_999_999_999 })).toString('base64url')
    const none = await rejected(auth.sessions.verifyAccess(`${header}.${payload}.`))
    assert.equal(none.code, 'SESSION_EXPIRED')
    const swapped = await rejected(auth.sessions.refresh(session.accessToken))
    assert.equal(swapped.code, 'SESSION_EXPIRED')
  } finally {
    await auth.close()
  }

  const weak = open({ mode: 'production', jwtSecret: 'password', bcryptCost: 12 })
  try {
    const error = await rejected(weak.users.signup(signupInput()))
    assert.equal(error.code, 'JWT_SECRET_WEAK')
    assert.equal(JSON.stringify(error).includes('password'), false)
  } finally {
    await weak.close()
  }

  const missing = open({ mode: 'development', jwtSecret: '', bcryptCost: 12 })
  try {
    const error = await rejected(missing.users.login({ email: 'ada@example.com', password: PASSWORD }))
    assert.equal(error.code, 'JWT_SECRET_MISSING')
  } finally {
    await missing.close()
  }

  const devWeak = open({ mode: 'development', jwtSecret: 'password', bcryptCost: 12 })
  try {
    const error = await rejected(devWeak.users.signup(signupInput('dev-weak@example.com')))
    assert.equal(error.code, 'JWT_SECRET_WEAK')
    assert.equal(JSON.stringify(error).includes('password'), false)
  } finally {
    await devWeak.close()
  }

  const testMode = open({ jwtSecret: 'abc' })
  try {
    const session = await testMode.users.signup(signupInput('short@example.com'))
    assert.equal(session.user.emailVerifiedAt, null)
  } finally {
    await testMode.close()
  }
})

test('bcrypt rejects more than 72 bytes and does not treat a truncated prefix as the password', async () => {
  const exact = `${'A'}${'a'.repeat(70)}1`
  assert.equal(Buffer.byteLength(exact), 72)
  const auth = open({ passwordPolicy: () => true })
  try {
    const tooLong = await rejected(auth.users.signup(signupInput('bytes@example.com', { password: 'a'.repeat(80) })))
    assert.equal(tooLong.code, 'PASSWORD_TOO_WEAK')
    assert.ok(Array.isArray(tooLong.details.missing) && tooLong.details.missing.includes('maxLength'))
    const wide = await rejected(auth.users.signup(signupInput('wide@example.com', { password: 'é'.repeat(40) })))
    assert.equal(wide.code, 'PASSWORD_TOO_WEAK')
    assert.ok(Array.isArray(wide.details.missing) && wide.details.missing.includes('maxLength'))
    assert.equal('é'.repeat(40).length < 72, true)

    const session = await auth.users.signup(signupInput('boundary@example.com', { password: exact }))
    const prefixed = await rejected(
      auth.users.changePassword({ userId: session.user.id, currentPassword: `${exact}x`, newPassword: 'Password2' }),
    )
    assert.equal(prefixed.code, 'INVALID_CREDENTIALS')
    const login = await auth.users.login({ email: 'boundary@example.com', password: exact })
    assert.equal(login.user.id, session.user.id)
  } finally {
    await auth.close()
  }
})

test('default bcrypt cost is 12', async () => {
  const { dir, databaseUrl } = fileDatabase()
  const auth = createAuthvora({
    storage: { databaseUrl },
    features: [],
    featureEnv: null,
    mode: 'test',
    loginMethods: ['password'],
    secondFactors: [],
    jwtSecret: SECRET,
    autoMigrate: true,
    authMode: 'bearer',
  })
  try {
    await auth.users.signup(signupInput('cost@example.com'))
    await auth.close()
    withFile(databaseUrl, (db) => {
      const row = db.prepare('SELECT password_hash FROM authvora_user_passwords').get()
      assert.match(present(defined(row).password_hash), /^\$2[ab]\$12\$/)
    })
  } finally {
    await auth.close()
    rmSync(dir, { recursive: true, force: true })
  }
})

test('http bearer and cookie sessions', async () => {
  const bearerAuth = open()
  const bearer = createAuthvoraHandler({ authvora: bearerAuth })
  try {
    const signup = await post(bearer, '/v1/signup', signupInput())
    assert.equal(signup.status, 201)
    assert.equal(signup.headers.get('cache-control'), 'no-store')
    assert.equal(signup.headers.getSetCookie().length, 0)
    const created = await signup.json()
    assert.equal(created.user.emailVerifiedAt, null)
    assert.equal(JSON.stringify(created).includes(PASSWORD), false)

    const verified = await post(bearer, '/v1/verify', {}, { authorization: `Bearer ${created.accessToken}` })
    assert.equal(verified.status, 200)
    assert.equal((await verified.json()).user.email, 'ada@example.com')

    const refreshed = await post(bearer, '/v1/refresh', { refreshToken: created.refreshToken })
    assert.equal(refreshed.status, 200)
    const next = await refreshed.json()
    const patched = await post(bearer, '/v1/me', { firstName: 'Augusta' }, { authorization: `Bearer ${next.accessToken}` })
    assert.equal(patched.status, 200)
    assert.equal((await patched.json()).user.firstName, 'Augusta')

    const loggedOut = await post(bearer, '/v1/logout', {}, { authorization: `Bearer ${next.accessToken}` })
    assert.equal(loggedOut.status, 200)
    const again = await post(bearer, '/v1/refresh', { refreshToken: next.refreshToken })
    assert.equal(again.status, 401)
    assert.equal((await again.json()).code, 'SESSION_REVOKED')
  } finally {
    await bearerAuth.close()
  }

  const cookieAuth = open({ authMode: 'cookie' })
  const cookies = createAuthvoraHandler({ authvora: cookieAuth })
  const secureCookies = createAuthvoraHandler({ authvora: cookieAuth, secure: true })
  try {
    const denied = await post(cookies, '/v1/signup', signupInput('cookie@example.com'))
    assert.equal(denied.status, 403)
    assert.equal((await denied.json()).code, 'CSRF_FAILED')

    const signup = await post(cookies, '/v1/signup', signupInput('cookie@example.com'), { 'x-authvora-csrf': '1' })
    assert.equal(signup.status, 201)
    const jar = createCookieJar()
    jar.store(signup)
    const setCookie = signup.headers.getSetCookie()
    const access = setCookie.find((line) => line.startsWith('authvora_access='))
    const refresh = setCookie.find((line) => line.startsWith('authvora_refresh='))
    assert.ok(access)
    const accessAttrs = access.split(';').slice(1).join(';')
    assert.match(accessAttrs, /HttpOnly/)
    assert.match(accessAttrs, /SameSite=Lax/)
    assert.equal(accessAttrs.includes('Secure'), false)
    assert.match(defined(refresh).split(';').slice(1).join(';'), /HttpOnly/)
    const body = await signup.json()
    assert.equal(body.accessToken, undefined)
    assert.equal(body.refreshToken, undefined)
    assert.equal(body.user.email, 'cookie@example.com')

    const header = jar.header()
    assert.match(header, /authvora_access=/)
    assert.match(header, /authvora_refresh=/)
    const unpatched = await post(cookies, '/v1/me', { firstName: 'Grace' }, { cookie: header })
    assert.equal(unpatched.status, 403)
    const patched = await post(cookies, '/v1/me', { firstName: 'Grace' }, { cookie: header, 'x-authvora-csrf': '1' })
    assert.equal(patched.status, 200)
    assert.equal((await patched.json()).user.firstName, 'Grace')

    const flagged = await post(secureCookies, '/v1/login', { email: 'cookie@example.com', password: PASSWORD }, { 'x-authvora-csrf': '1' })
    const secureLine = flagged.headers.getSetCookie().find((line) => line.startsWith('authvora_access='))
    const secureAttrs = defined(secureLine).split(';').slice(1).join(';')
    assert.match(secureAttrs, /HttpOnly/)
    assert.match(secureAttrs, /Secure/)

    const https = await post(
      cookies,
      '/v1/login',
      { email: 'cookie@example.com', password: PASSWORD },
      { 'x-authvora-csrf': '1' },
      'https://auth.example',
    )
    assert.match(defined(https.headers.getSetCookie().find((line) => line.startsWith('authvora_refresh='))).split(';').slice(1).join(';'), /Secure/)

    const noneAuth = open({ authMode: 'cookie', cookies: { sameSite: 'None' } })
    const noneHandler = createAuthvoraHandler({ authvora: noneAuth })
    try {
      const noneSignup = await post(noneHandler, '/v1/signup', signupInput('none@example.com'), { 'x-authvora-csrf': '1' })
      assert.equal(noneSignup.status, 201)
      const noneLine = noneSignup.headers.getSetCookie().find((line) => line.startsWith('authvora_access='))
      const noneAttrs = defined(noneLine).split(';').slice(1).join(';')
      assert.match(noneAttrs, /HttpOnly/)
      assert.match(noneAttrs, /Secure/)
      assert.match(noneAttrs, /SameSite=None/)
    } finally {
      await noneAuth.close()
    }

    const loggedOut = await post(cookies, '/v1/logout', {}, { cookie: header, 'x-authvora-csrf': '1' })
    assert.equal(loggedOut.status, 200)
    const cleared = loggedOut.headers.getSetCookie()
    assert.ok(cleared.every((line) => line.includes('HttpOnly') && line.includes('Max-Age=0')))
    jar.store(loggedOut)
    assert.equal(jar.header(), '')
  } finally {
    await cookieAuth.close()
  }
})

test('http logout revokes with a live refresh token when the access token is expired', async () => {
  let now = Date.parse('2026-06-01T00:00:00.000Z')
  const auth = open({
    accessTtlSeconds: 60,
    refreshTtlSeconds: 3600,
    now: () => new Date(now),
  })
  const handler = createAuthvoraHandler({ authvora: auth })
  try {
    const signup = await post(handler, '/v1/signup', signupInput('expire-logout@example.com'))
    assert.equal(signup.status, 201)
    const created = await signup.json()
    now += 61_000
    const loggedOut = await post(handler, '/v1/logout', {
      accessToken: created.accessToken,
      refreshToken: created.refreshToken,
    })
    assert.equal(loggedOut.status, 200)
    const again = await post(handler, '/v1/refresh', { refreshToken: created.refreshToken })
    assert.equal(again.status, 401)
    assert.equal((await again.json()).code, 'SESSION_REVOKED')
  } finally {
    await auth.close()
  }
})

test('signup gates and pending migrations', async () => {
  const invite = open({ signupMode: 'inviteOnly' })
  try {
    const error = await rejected(invite.users.signup(signupInput('invite@example.com')))
    assert.equal(error.code, 'SIGNUP_INVITE_ONLY')
  } finally {
    await invite.close()
  }

  const method = open({ features: ['oauth-google'], loginMethods: ['google'] })
  try {
    const error = await rejected(method.users.signup(signupInput('method@example.com')))
    assert.equal(error.code, 'LOGIN_METHOD_DISABLED')
  } finally {
    await method.close()
  }

  const pending = open({ autoMigrate: false })
  try {
    const error = await rejected(pending.users.signup(signupInput()))
    assert.equal(error.code, 'MIGRATIONS_PENDING')
  } finally {
    await pending.close()
  }

  assert.throws(
    () => open({ mode: 'production', bcryptCost: 4 }),
    (error: unknown) => error instanceof AuthvoraError && error.code === 'INVALID_CONFIG',
  )
})

test('health is a public doctor subset and omits secrets', async () => {
  const pending = open({ autoMigrate: false, authMode: 'cookie' })
  const pendingHandler = createAuthvoraHandler({ authvora: pending })
  try {
    const unhealthy = await pendingHandler(new Request('http://127.0.0.1/v1/health'))
    const unhealthyBody = (await unhealthy.json()) as { ok: boolean; checks: Array<{ code: string; ok?: boolean; detail?: string }> }
    assert.equal(unhealthy.status, 503)
    assert.equal(unhealthyBody.ok, false)
    assert.equal(unhealthyBody.checks.some((check) => check.code === 'MIGRATIONS_PENDING'), true)
    assert.equal('config' in unhealthyBody, false)
    assert.equal(JSON.stringify(unhealthyBody).includes(SECRET), false)
    const posted = await pendingHandler(new Request('http://127.0.0.1/v1/health', { method: 'POST' }))
    assert.equal(posted.status, 405)
  } finally {
    await pending.close()
  }

  const auth = open({ authMode: 'cookie' })
  const handler = createAuthvoraHandler({ authvora: auth })
  try {
    const healthy = await handler(new Request('http://127.0.0.1/v1/health'))
    const body = (await healthy.json()) as { ok: boolean; checks: Array<{ code: string; ok?: boolean; detail?: string }> }
    assert.equal(healthy.status, 200)
    assert.equal(body.ok, true)
    assert.equal(body.checks.some((check) => check.code === 'DATABASE_REACHABLE' && check.ok === true), true)
    assert.equal(body.checks.every((check) => check.detail === undefined), true)
    assert.equal(JSON.stringify(body).includes(SECRET), false)
  } finally {
    await auth.close()
  }
})
