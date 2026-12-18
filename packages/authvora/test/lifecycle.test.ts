import assert from 'node:assert/strict'
import { createHash, randomUUID } from 'node:crypto'
import { mkdtempSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import test from 'node:test'
import { createAuthvoraHandler } from 'authvora/http'
import { createAuthvora, redactMessage, type AuthvoraConfigInput, type AuthvoraEvent, type SignupInput } from 'authvora/server'
import { present, rejected, type AuthHandler, defined } from './support.ts'

for (const key of Object.keys(process.env)) {
  if (/^AUTHVORA_(GOOGLE|FACEBOOK|GITHUB|APPLE|OAUTH|TOTP|WEBAUTHN|EMAIL_OTP|PUBLIC|LOG|MCP)_/.test(key)) delete process.env[key]
}

const SECRET = 'test-secret-test-secret-test-secret'
const PASSWORD = 'Password1'
const FEATURES = ['tenancy', 'tenant-api-keys', 'account-lifecycle', 'admin-users', 'oauth-google']

function sha256(value: string) {
  return createHash('sha256').update(value).digest('hex')
}

function open(overrides: Partial<AuthvoraConfigInput> = {}) {
  return createAuthvora({
    storage: { databaseUrl: 'sqlite::memory:' },
    features: FEATURES,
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

function signupInput(email: string, extra: Partial<SignupInput> = {}): SignupInput {
  return { email, password: PASSWORD, acceptedTermsAndPrivacy: true, firstName: 'Ada', ...extra }
}

function fileDatabase(): { dir: string; databaseUrl: string } {
  const dir = mkdtempSync(path.join(tmpdir(), 'authvora-lifecycle-'))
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


function call(handler: AuthHandler, method: string, pathname: string, body?: unknown, headers: Record<string, string> = {}) {
  return handler(
    new Request(`http://127.0.0.1${pathname}`, {
      method,
      headers: { 'content-type': 'application/json', ...headers },
      body: method === 'GET' || method === 'HEAD' ? undefined : JSON.stringify(body ?? {}),
    }),
  )
}

function bearer(token: string): Record<string, string> {
  return { authorization: `Bearer ${token}` }
}

async function bodyOf(response: Response) {
  return { status: response.status, body: await response.json(), headers: response.headers }
}

test('api keys rotate once, verify the founder, and reject a forged key', async () => {
  const events: AuthvoraEvent[] = []
  const revealed: string[] = []
  const { databaseUrl } = fileDatabase()
  const auth = open({
    storage: { databaseUrl },
    hooks: {
      onEvent: (event) => {
        events.push(event)
      },
    },
  })
  const handler = createAuthvoraHandler({ authvora: auth })
  try {
    const ada = await auth.users.signup(signupInput('ada@example.com'))
    const grace = await auth.users.signup(signupInput('grace@example.com'))
    const invite = await auth.tenants.invite(ada.accessToken, present(ada.tenantId), { email: 'grace@example.com' })
    await auth.tenants.acceptInvite(grace.accessToken, invite.token)
    const denied = await bodyOf(await call(handler, 'POST', `/v1/tenants/${ada.tenantId}/api-keys/rotate`, {}, bearer(grace.accessToken)))
    assert.equal(denied.status, 403)
    assert.equal(denied.body.code, 'TENANT_FORBIDDEN')
    const metaDenied = await bodyOf(await call(handler, 'GET', `/v1/tenants/${ada.tenantId}/api-keys`, undefined, bearer(grace.accessToken)))
    assert.equal(metaDenied.status, 403)
    assert.equal(metaDenied.body.code, 'TENANT_FORBIDDEN')
    const empty = await bodyOf(await call(handler, 'GET', `/v1/tenants/${ada.tenantId}/api-keys`, undefined, bearer(ada.accessToken)))
    assert.equal(empty.status, 200)
    assert.deepEqual(empty.body, { hasKey: false, prefix: null, createdAt: null, rotatedAt: null })
    const missingTenant = await rejected(auth.apiKeys.rotate(ada.accessToken, randomUUID()))
    assert.equal(missingTenant.code, 'TENANT_NOT_FOUND')

    const rotated = await bodyOf(await call(handler, 'POST', `/v1/tenants/${ada.tenantId}/api-keys/rotate`, {}, bearer(ada.accessToken)))
    assert.equal(rotated.status, 200)
    assert.match(rotated.body.apiKey, /^avk_[0-9a-f]{64}$/)
    assert.equal(rotated.body.prefix, rotated.body.apiKey.slice(0, 12))
    assert.equal(rotated.body.hasKey, true)
    const verified = await auth.apiKeys.verify(rotated.body.apiKey)
    assert.deepEqual(verified, { tenantId: ada.tenantId, founderUserId: ada.user.id })
    const meta = await bodyOf(await call(handler, 'GET', `/v1/tenants/${ada.tenantId}/api-keys`, undefined, bearer(ada.accessToken)))
    assert.equal(meta.status, 200)
    assert.equal(meta.body.apiKey, undefined)
    assert.equal(meta.body.prefix, rotated.body.prefix)
    assert.equal(JSON.stringify(meta.body).includes(rotated.body.apiKey), false)
    assert.equal(JSON.stringify(events).includes(rotated.body.apiKey), false)
    const forged = `${rotated.body.apiKey.slice(0, -1)}${rotated.body.apiKey.endsWith('a') ? 'b' : 'a'}`
    const invalid = await rejected(auth.apiKeys.verify(forged))
    assert.equal(invalid.code, 'INVALID_API_KEY')
    assert.equal(invalid.message.includes(forged), false)
    const malformed = await rejected(auth.apiKeys.verify('not-a-key'))
    assert.equal(malformed.code, 'INVALID_API_KEY')
    const again = await auth.apiKeys.rotate(ada.accessToken, present(ada.tenantId))
    revealed.push(rotated.body.apiKey, again.apiKey)
    assert.notEqual(again.apiKey, rotated.body.apiKey)
    assert.equal(again.createdAt, rotated.body.createdAt)
    const stale = await rejected(auth.apiKeys.verify(rotated.body.apiKey))
    assert.equal(stale.code, 'INVALID_API_KEY')
    const current = await auth.apiKeys.verify(again.apiKey)
    assert.equal(current.founderUserId, ada.user.id)
    await auth.tenants.transferFounder(ada.accessToken, present(ada.tenantId), { userId: grace.user.id })
    const moved = await auth.apiKeys.verify(again.apiKey)
    assert.equal(moved.founderUserId, grace.user.id)
    assert.equal(moved.tenantId, ada.tenantId)
    await auth.users.disable(grace.user.id)
    const blockedKey = await rejected(auth.apiKeys.verify(again.apiKey))
    assert.equal(blockedKey.code, 'ACCOUNT_DISABLED')
    assert.equal(blockedKey.message.includes(again.apiKey), false)
    assert.equal(redactMessage(new Error(`leak ${again.apiKey}`)).includes(again.apiKey), false)
    const status = await auth.migrationStatus()
    assert.equal(defined(status.features.find((feature) => feature.feature === 'tenant-api-keys')).applied, true)
  } finally {
    await auth.close()
  }

  withFile(databaseUrl, (db) => {
    const rows = db.prepare('SELECT prefix, secret_hash FROM authvora_tenant_api_keys').all()
    assert.equal(rows.length, 1)
    assert.equal(present(defined(rows[0]).prefix).length, 12)
    assert.match(present(rows[0].secret_hash), /^[a-f0-9]{64}$/)
    const dump = JSON.stringify(db.prepare('SELECT * FROM authvora_tenant_api_keys').all())
    assert.equal(dump.includes(present(rows[0].secret_hash)), true)
    for (const secret of revealed) assert.equal(dump.includes(secret), false)
  })
})

test('session list shows the current request and revoke leaves the other session', async () => {
  const auth = open({ features: ['tenancy'] })
  const handler = createAuthvoraHandler({ authvora: auth, trustProxy: true })
  try {
    const signup = await bodyOf(
      await call(handler, 'POST', '/v1/signup', signupInput('ada@example.com'), {
        'user-agent': 'SignupAgent/1',
        'x-forwarded-for': '203.0.113.4',
      }),
    )
    assert.equal(signup.status, 201)
    const login = await bodyOf(
      await call(handler, 'POST', '/v1/login', { email: 'ada@example.com', password: PASSWORD }, {
        'user-agent': 'LoginAgent/2',
        'x-forwarded-for': '203.0.113.9',
        'x-authvora-session-label': 'Laptop',
      }),
    )
    assert.equal(login.status, 200)
    const listed = await bodyOf(await call(handler, 'GET', '/v1/sessions', undefined, bearer(login.body.accessToken)))
    assert.equal(listed.status, 200)
    assert.equal(listed.body.currentSessionId, login.body.sessionId)
    const current = listed.body.sessions.find((session: { id: string; current?: boolean }) => session.current === true)
    assert.equal(current.id, login.body.sessionId)
    assert.equal(current.ip, '203.0.113.9')
    assert.equal(current.userAgent, 'LoginAgent/2')
    assert.equal(current.label, 'Laptop')
    assert.equal(listed.body.sessions.some((session: { id: string; current?: boolean }) => session.id === signup.body.sessionId && session.current === false), true)
    const missing = await bodyOf(await call(handler, 'GET', '/v1/sessions'))
    assert.equal(missing.status, 401)
    assert.equal(missing.body.code, 'SESSION_EXPIRED')

    const other = await auth.users.signup(signupInput('grace@example.com'))
    const foreign = await bodyOf(await call(handler, 'DELETE', `/v1/sessions/${other.sessionId}`, {}, bearer(login.body.accessToken)))
    assert.equal(foreign.status, 404)
    assert.equal(foreign.body.code, 'NOT_FOUND')
    const kept = await auth.sessions.verifyAccess(other.accessToken)
    assert.equal(kept.sessionId, other.sessionId)

    const revoked = await bodyOf(await call(handler, 'DELETE', `/v1/sessions/${signup.body.sessionId}`, {}, bearer(login.body.accessToken)))
    assert.equal(revoked.status, 200)
    assert.equal(revoked.body.revoked, true)
    const gone = await rejected(auth.sessions.verifyAccess(signup.body.accessToken))
    assert.equal(gone.code, 'SESSION_REVOKED')
    const still = await auth.sessions.verifyAccess(login.body.accessToken)
    assert.equal(still.sessionId, login.body.sessionId)
    const others = await bodyOf(await call(handler, 'DELETE', '/v1/sessions', {}, bearer(login.body.accessToken)))
    assert.equal(others.status, 200)
    assert.equal(others.body.revoked, 0)
    const all = await bodyOf(await call(handler, 'DELETE', '/v1/sessions?all=true', {}, bearer(login.body.accessToken)))
    assert.equal(all.status, 200)
    assert.equal(all.body.revoked, 1)
    const after = await rejected(auth.sessions.verifyAccess(login.body.accessToken))
    assert.equal(after.code, 'SESSION_REVOKED')
  } finally {
    await auth.close()
  }
})

test('cookie session delete requires the csrf header', async () => {
  const auth = open({ features: [], authMode: 'cookie' })
  const handler = createAuthvoraHandler({ authvora: auth })
  try {
    const signup = await call(handler, 'POST', '/v1/signup', signupInput('ada@example.com'), { 'x-authvora-csrf': '1' })
    assert.equal(signup.status, 201)
    const cookie = signup.headers.getSetCookie().find((line) => line.startsWith('authvora_access='))
    const header = defined(cookie).split(';')[0]
    const denied = await bodyOf(await call(handler, 'DELETE', '/v1/sessions?all=1', {}, { cookie: header }))
    assert.equal(denied.status, 403)
    assert.equal(denied.body.code, 'CSRF_FAILED')
    const allowed = await bodyOf(await call(handler, 'DELETE', '/v1/sessions?all=1', {}, { cookie: header, 'x-authvora-csrf': '1' }))
    assert.equal(allowed.status, 200)
    assert.equal(allowed.body.revoked, 1)
  } finally {
    await auth.close()
  }
})

test('disable, blacklist, and soft delete block login; hard delete removes rows', async () => {
  const deleted: Array<'soft' | 'hard'> = []
  const events: string[] = []
  const { databaseUrl } = fileDatabase()
  const auth = open({
    storage: { databaseUrl },
    hooks: {
      onEvent: (event) => {
        events.push(event.event)
      },
      onUserDeleted: (input) => {
        deleted.push(input.mode)
      },
    },
  })
  try {
    const disabled = await auth.users.signup(signupInput('disabled@example.com'))
    await auth.users.disable(disabled.user.id, { ip: '203.0.113.7' })
    const disabledLogin = await rejected(auth.users.login({ email: 'disabled@example.com', password: PASSWORD }))
    assert.equal(disabledLogin.code, 'ACCOUNT_DISABLED')
    assert.equal(events.includes('user.disabled'), true)
    const disabledCount = events.filter((name) => name === 'user.disabled').length
    await auth.users.disable(disabled.user.id)
    assert.equal(events.filter((name) => name === 'user.disabled').length, disabledCount)
    const disabledRow = await auth.users.get(disabled.user.id)
    assert.equal(defined(disabledRow).disabled, true)
    assert.equal(defined(disabledRow).deletedAt, null)

    const blocked = await auth.users.signup(signupInput('blocked@example.com'))
    const blockedKey = await auth.apiKeys.rotate(blocked.accessToken, present(blocked.tenantId))
    await auth.users.blacklist(blocked.user.id)
    const blockedSession = await rejected(auth.sessions.verifyAccess(blocked.accessToken))
    assert.equal(blockedSession.code, 'SESSION_REVOKED')
    const blockedLogin = await rejected(auth.users.login({ email: 'blocked@example.com', password: PASSWORD }))
    assert.equal(blockedLogin.code, 'ACCOUNT_DISABLED')
    const blockedKeyCheck = await rejected(auth.apiKeys.verify(blockedKey.apiKey))
    assert.equal(blockedKeyCheck.code, 'ACCOUNT_DISABLED')
    const blockedRow = await auth.users.get(blocked.user.id)
    assert.equal(defined(blockedRow).blacklisted, true)
    assert.equal(defined(blockedRow).disabled, false)

    const soft = await auth.users.signup(signupInput('soft@example.com'))
    const softToken = soft.accessToken
    const softKey = await auth.apiKeys.rotate(soft.accessToken, present(soft.tenantId))
    await auth.users.softDelete(soft.user.id)
    assert.deepEqual(deleted, ['soft'])
    const softLogin = await rejected(auth.users.login({ email: 'soft@example.com', password: PASSWORD }))
    assert.equal(softLogin.code, 'ACCOUNT_DISABLED')
    const softVerify = await rejected(auth.sessions.verifyAccess(softToken))
    assert.equal(softVerify.code, 'SESSION_REVOKED')
    const softKeyCheck = await rejected(auth.apiKeys.verify(softKey.apiKey))
    assert.equal(softKeyCheck.code, 'ACCOUNT_DISABLED')
    const reuse = await rejected(auth.users.signup(signupInput('soft@example.com')))
    assert.equal(reuse.code, 'EMAIL_IN_USE')
    const softRow = await auth.users.get(soft.user.id)
    assert.equal(typeof defined(softRow).deletedAt, 'string')
    assert.equal(events.includes('user.soft_deleted'), true)

    const shared = await auth.users.signup(signupInput('shared@example.com'))
    const guest = await auth.users.signup(signupInput('guest@example.com'))
    const invite = await auth.tenants.invite(shared.accessToken, present(shared.tenantId), { email: 'guest@example.com' })
    await auth.tenants.acceptInvite(guest.accessToken, invite.token)
    const blockedDelete = await rejected(auth.users.hardDelete(shared.user.id))
    assert.equal(blockedDelete.code, 'INVALID_INPUT')
    assert.equal(defined(await auth.users.get(shared.user.id)).email, 'shared@example.com')
    const sharedKey = await auth.apiKeys.rotate(shared.accessToken, present(shared.tenantId))
    await auth.users.hardDelete(guest.user.id)
    const sharedStill = await auth.apiKeys.verify(sharedKey.apiKey)
    assert.equal(sharedStill.founderUserId, shared.user.id)
    assert.equal(sharedStill.tenantId, shared.tenantId)

    const solo = await auth.users.signup(signupInput('solo@example.com', { firstName: 'Solo' }))
    const soloId = solo.user.id
    const soloTenant = solo.tenantId
    const soloKey = await auth.apiKeys.rotate(solo.accessToken, present(soloTenant))
    await auth.users.hardDelete(soloId)
    assert.deepEqual(deleted, ['soft', 'hard', 'hard'])
    assert.equal(events.includes('user.hard_deleted'), true)
    assert.equal(await auth.users.get(soloId), null)
    const again = await auth.users.signup(signupInput('solo@example.com'))
    assert.equal(again.user.email, 'solo@example.com')
    assert.notEqual(again.user.id, soloId)
    await auth.close()

    withFile(databaseUrl, (db) => {
      const user = db.prepare('SELECT id FROM authvora_users WHERE id = ?').get(soloId)
      const sessions = db.prepare('SELECT id FROM authvora_sessions WHERE user_id = ?').all(soloId)
      const passwords = db.prepare('SELECT id FROM authvora_user_passwords WHERE user_id = ?').all(soloId)
      const tenant = db.prepare('SELECT id FROM authvora_tenants WHERE id = ?').get(soloTenant)
      const key = db.prepare('SELECT id FROM authvora_tenant_api_keys WHERE tenant_id = ?').get(soloTenant)
      const sharedKeyRow = db.prepare('SELECT secret_hash FROM authvora_tenant_api_keys WHERE tenant_id = ?').get(shared.tenantId)
      const audit = db.prepare('SELECT id FROM authvora_audit_logs WHERE actor_user_id = ?').all(soloId)
      assert.equal(user, undefined)
      assert.equal(sessions.length, 0)
      assert.equal(passwords.length, 0)
      assert.equal(tenant, undefined)
      assert.equal(key, undefined)
      assert.equal(typeof defined(sharedKeyRow).secret_hash, 'string')
      assert.equal(JSON.stringify(sharedKeyRow).includes(soloKey.apiKey), false)
      assert.equal(audit.length, 0)
    })
  } finally {
    await auth.close()
  }
})

test('transfer founder updates founderUserId and membership', async () => {
  const transferred: Array<{ tenantId: string; fromUserId: string; toUserId: string }> = []
  const auth = open({
    features: ['tenancy'],
    hooks: {
      onFounderTransferred: (input) => {
        transferred.push(input)
      },
    },
  })
  try {
    const ada = await auth.users.signup(signupInput('ada@example.com'))
    const grace = await auth.users.signup(signupInput('grace@example.com'))
    const invite = await auth.tenants.invite(ada.accessToken, present(ada.tenantId), { email: 'grace@example.com' })
    await auth.tenants.acceptInvite(grace.accessToken, invite.token)
    const handler = createAuthvoraHandler({ authvora: auth })
    const outsider = await rejected(auth.tenants.transferFounder(grace.accessToken, present(ada.tenantId), { userId: grace.user.id }))
    assert.equal(outsider.code, 'TENANT_FORBIDDEN')
    const moved = await bodyOf(
      await call(handler, 'POST', `/v1/tenants/${ada.tenantId}/transfer-founder`, { userId: grace.user.id }, bearer(ada.accessToken)),
    )
    assert.equal(moved.status, 200)
    assert.equal(moved.body.tenant.founderUserId, grace.user.id)
    assert.equal(moved.body.isFounder, false)
    assert.equal(moved.body.role, 'owner')
    const page = await auth.tenants.members(grace.accessToken, present(ada.tenantId))
    assert.equal(defined(page.members.find((member) => member.userId === grace.user.id)).role, 'owner')
    assert.equal(defined(page.members.find((member) => member.userId === ada.user.id)).role, 'owner')
    assert.deepEqual(transferred, [{ tenantId: ada.tenantId, fromUserId: ada.user.id, toUserId: grace.user.id }])
  } finally {
    await auth.close()
  }
})

test('admin search and get are limited to platform admins', async () => {
  const { databaseUrl } = fileDatabase()
  const first = open({ storage: { databaseUrl } })
  const ada = await first.users.signup(signupInput('ada@example.com', { firstName: 'Ada', lastName: 'Lovelace' }))
  const grace = await first.users.signup(signupInput('grace@example.com', { firstName: 'Grace' }))
  await first.close()
  withFile(databaseUrl, (db) => {
    db.prepare('UPDATE authvora_users SET is_admin = 1 WHERE email = ?').run('ada@example.com')
  })
  const auth = open({ storage: { databaseUrl } })
  const handler = createAuthvoraHandler({ authvora: auth })
  try {
    const forbidden = await rejected(auth.admin.users.search(grace.accessToken, { q: 'ada' }))
    assert.equal(forbidden.code, 'ADMIN_REQUIRED')
    const httpForbidden = await bodyOf(await call(handler, 'GET', '/v1/admin/users?q=ada', undefined, bearer(grace.accessToken)))
    assert.equal(httpForbidden.status, 403)
    assert.equal(httpForbidden.body.code, 'ADMIN_REQUIRED')
    const empty = await auth.admin.users.search(ada.accessToken, { q: '   ' })
    assert.deepEqual(empty, { users: [], nextCursor: null })
    const wildcard = await auth.admin.users.search(ada.accessToken, { q: '%' })
    assert.equal(wildcard.users.length, 0)
    const page = await bodyOf(await call(handler, 'GET', '/v1/admin/users?q=lovelace&limit=1', undefined, bearer(ada.accessToken)))
    assert.equal(page.status, 200)
    assert.equal(page.body.users.length, 1)
    assert.equal(page.body.users[0].email, 'ada@example.com')
    assert.equal(page.body.users[0].isAdmin, true)
    assert.equal(page.body.users[0].plan, undefined)
    assert.equal(JSON.stringify(page.body).includes('stripe'), false)
    const found = await auth.admin.users.get(ada.accessToken, grace.user.id)
    assert.equal(found.email, 'grace@example.com')
    assert.equal(found.blacklisted, false)
    const missing = await rejected(auth.admin.users.get(ada.accessToken, randomUUID()))
    assert.equal(missing.code, 'USER_NOT_FOUND')
    const firstPage = await auth.admin.users.search(ada.accessToken, { q: 'example.com', limit: 1 })
    assert.equal(firstPage.users.length, 1)
    assert.equal(typeof firstPage.nextCursor, 'string')
    const secondPage = await auth.admin.users.search(ada.accessToken, { q: 'example.com', limit: 1, cursor: firstPage.nextCursor })
    assert.equal(secondPage.users.length, 1)
    assert.notEqual(secondPage.users[0].id, firstPage.users[0].id)
    const badCursor = await rejected(auth.admin.users.search(ada.accessToken, { q: 'ada', cursor: 'nope' }))
    assert.equal(badCursor.code, 'INVALID_INPUT')
    const badLimit = await bodyOf(await call(handler, 'GET', '/v1/admin/users?q=ada&limit=99', undefined, bearer(ada.accessToken)))
    assert.equal(badLimit.status, 400)
    assert.equal(badLimit.body.code, 'INVALID_INPUT')
  } finally {
    await auth.close()
  }
})

test('gdpr export contains the user, sessions, and identities without secrets', async () => {
  const { databaseUrl } = fileDatabase()
  const auth = open({ storage: { databaseUrl } })
  const ada = await auth.users.signup(signupInput('ada@example.com'))
  const key = await auth.apiKeys.rotate(ada.accessToken, present(ada.tenantId))
  const userId = ada.user.id
  await auth.close()
  let passwordHash = ''
  let secretHash = ''
  withFile(databaseUrl, (db) => {
    const passwordRow = db.prepare('SELECT password_hash FROM authvora_user_passwords WHERE user_id = ?').get(userId)
    assert.ok(passwordRow)
    passwordHash = present(passwordRow.password_hash)
    const secretRow = db.prepare('SELECT secret_hash FROM authvora_tenant_api_keys').get()
    assert.ok(secretRow)
    secretHash = present(secretRow.secret_hash)
    const now = '2026-06-01T00:00:00.000Z'
    db.prepare(
      `INSERT INTO authvora_oauth_identities (id, user_id, provider, subject, email, created_at, updated_at)
       VALUES (?, ?, 'google', 'subject-1', 'ada@example.com', ?, ?)`,
    ).run(randomUUID(), userId, now, now)
  })
  const next = open({ storage: { databaseUrl } })
  const handler = createAuthvoraHandler({ authvora: next })
  try {
    const login = await next.users.login({ email: 'ada@example.com', password: PASSWORD })
    const exported = await bodyOf(await call(handler, 'GET', '/v1/me/export', undefined, bearer(login.accessToken)))
    assert.equal(exported.status, 200)
    assert.equal(exported.body.user.email, 'ada@example.com')
    assert.equal(exported.body.user.passwordHash, undefined)
    assert.ok(exported.body.sessions.length >= 1)
    assert.equal(exported.body.sessions[0].refreshTokenHash, undefined)
    assert.equal(exported.body.identities.length, 1)
    assert.equal(exported.body.identities[0].provider, 'google')
    assert.equal(exported.body.identities[0].subject, 'subject-1')
    const encoded = JSON.stringify(exported.body)
    assert.equal(encoded.includes(passwordHash), false)
    assert.equal(encoded.includes(secretHash), false)
    assert.equal(encoded.includes(key.apiKey), false)
    assert.equal(encoded.includes(PASSWORD), false)
    assert.equal(sha256(key.apiKey), secretHash)
  } finally {
    await next.close()
  }
})

test('cookie api key rotate requires the csrf header', async () => {
  const auth = open({ authMode: 'cookie' })
  const handler = createAuthvoraHandler({ authvora: auth })
  try {
    const signup = await call(handler, 'POST', '/v1/signup', signupInput('ada@example.com'), { 'x-authvora-csrf': '1' })
    assert.equal(signup.status, 201)
    const created = await signup.json()
    const cookie = signup.headers.getSetCookie().find((line) => line.startsWith('authvora_access='))
    const header = defined(cookie).split(';')[0]
    const denied = await bodyOf(
      await call(handler, 'POST', `/v1/tenants/${created.tenantId}/api-keys/rotate`, {}, { cookie: header }),
    )
    assert.equal(denied.status, 403)
    assert.equal(denied.body.code, 'CSRF_FAILED')
    assert.equal(JSON.stringify(denied.body).includes('avk_'), false)
    const allowed = await bodyOf(
      await call(handler, 'POST', `/v1/tenants/${created.tenantId}/api-keys/rotate`, {}, { cookie: header, 'x-authvora-csrf': '1' }),
    )
    assert.equal(allowed.status, 200)
    assert.match(allowed.body.apiKey, /^avk_[0-9a-f]{64}$/)
  } finally {
    await auth.close()
  }
})

test('a throwing delete hook leaves the account deleted', async () => {
  const auth = open({
    hooks: {
      onUserDeleted: () => {
        throw new Error('billing failed')
      },
    },
  })
  try {
    const ada = await auth.users.signup(signupInput('ada@example.com'))
    await assert.rejects(
      () => auth.users.softDelete(ada.user.id),
      (error: unknown) => {
        const failed = error as { message?: string; code?: string }
        assert.equal(failed.message, 'billing failed')
        assert.equal(failed.code, undefined)
        return true
      },
    )
    const row = await auth.users.get(ada.user.id)
    assert.equal(typeof defined(row).deletedAt, 'string')
    const second = await auth.users.softDelete(ada.user.id)
    assert.deepEqual(second, { ok: true })
  } finally {
    await auth.close()
  }
})

test('lifecycle routes report feature disabled when the feature is off', async () => {
  const auth = open({ features: ['tenancy'] })
  const handler = createAuthvoraHandler({ authvora: auth })
  try {
    const ada = await auth.users.signup(signupInput('ada@example.com'))
    const rotate = await rejected(auth.apiKeys.rotate(ada.accessToken, present(ada.tenantId)))
    assert.equal(rotate.code, 'FEATURE_DISABLED')
    const verify = await rejected(auth.apiKeys.verify(`avk_${'ab'.repeat(32)}`))
    assert.equal(verify.code, 'FEATURE_DISABLED')
    const httpRotate = await bodyOf(await call(handler, 'POST', `/v1/tenants/${ada.tenantId}/api-keys/rotate`, {}, bearer(ada.accessToken)))
    assert.equal(httpRotate.status, 404)
    assert.equal(httpRotate.body.code, 'FEATURE_DISABLED')
    const soft = await rejected(auth.users.softDelete(ada.user.id))
    assert.equal(soft.code, 'FEATURE_DISABLED')
    const exported = await bodyOf(await call(handler, 'GET', '/v1/me/export', undefined, bearer(ada.accessToken)))
    assert.equal(exported.status, 404)
    assert.equal(exported.body.code, 'FEATURE_DISABLED')
    const admin = await bodyOf(await call(handler, 'GET', '/v1/admin/users?q=ada', undefined, bearer(ada.accessToken)))
    assert.equal(admin.status, 404)
    assert.equal(admin.body.code, 'FEATURE_DISABLED')
  } finally {
    await auth.close()
  }
})
