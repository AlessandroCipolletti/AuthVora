import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import test from 'node:test'
import { createAuthvoraHandler } from 'authvora/http'
import { createAuthvora, toPayvoraAuthenticate, AuthvoraError, type AuthvoraConfigInput, type AuthvoraEvent, type CanInviteMembersCheck, type SignupInput } from 'authvora/server'
import { createFakeMailer } from 'authvora/testing'
import { rejected, type AuthHandler, present, defined } from './support.ts'

for (const key of Object.keys(process.env)) {
  if (/^AUTHVORA_(GOOGLE|FACEBOOK|GITHUB|APPLE|OAUTH|TOTP|WEBAUTHN|EMAIL_OTP|PUBLIC|LOG|MCP)_/.test(key)) delete process.env[key]
}

const SECRET = 'test-secret-test-secret-test-secret'
const PASSWORD = 'Password1'
const HOUR = 48 * 60 * 60 * 1000

function sha256(value: string) {
  return createHash('sha256').update(value).digest('hex')
}

function open(overrides: Partial<AuthvoraConfigInput> = {}) {
  return createAuthvora({
    storage: { databaseUrl: 'sqlite::memory:' },
    features: ['tenancy'],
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

function claimsOf(token: string) {
  return JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString('utf8'))
}

function fileDatabase(): { dir: string; databaseUrl: string } {
  const dir = mkdtempSync(path.join(tmpdir(), 'authvora-tenant-'))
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

function clock(start = Date.parse('2026-06-01T12:00:00.000Z')) {
  let current = start
  return {
    now: () => new Date(current),
    advance(ms: number) {
      current += ms
    },
  }
}


function call(handler: AuthHandler, method: string, pathname: string, body: unknown, headers: Record<string, string> = {}) {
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

test('signup creates a personal tenant and stores only the invite hash', async () => {
  const events: AuthvoraEvent[] = []
  const created: string[] = []
  const mailer = createFakeMailer()
  const { dir, databaseUrl } = fileDatabase()
  const auth = open({
    storage: { databaseUrl },
    hooks: {
      onTenantCreated: (tenant) => {
        created.push(tenant.id)
      },
      onEvent: (event) => {
        events.push(event)
      },
      sendMail: (message) => mailer.sendMail(message),
    },
  })
  try {
    const session = await auth.users.signup(signupInput())
    assert.equal(session.role, 'owner')
    assert.equal(session.tenantId, created[0])
    assert.equal(claimsOf(session.accessToken).tid, session.tenantId)
    assert.equal(claimsOf(session.accessToken).role, undefined)
    assert.equal(events.some((event) => event.event === 'tenant.created' && event.tenantId === session.tenantId), true)
    const listed = await auth.tenants.list(session.accessToken)
    assert.equal(listed.tenants.length, 1)
    assert.equal(listed.tenants[0].name, 'Ada')
    assert.equal(listed.tenants[0].isFounder, true)
    const doctor = await auth.doctor()
    for (const table of ['authvora_tenants', 'authvora_tenant_members', 'authvora_tenant_invites', 'authvora_tenant_member_audit']) {
      assert.equal(doctor.presentTables.includes(table), true, table)
    }
    const invite = await auth.tenants.invite(session.accessToken, present(session.tenantId), { email: 'grace@example.com' })
    assert.equal(defined(mailer.messages.at(-1)).type, 'tenant_invite')
    assert.equal(defined(mailer.messages.at(-1)).data.token, invite.token)
    assert.equal(defined(mailer.messages.at(-1)).data.tenantName, 'Ada')
    assert.equal(JSON.stringify(events).includes(invite.token), false)
    await auth.close()
    const row = withFile(databaseUrl, (db) => db.prepare('SELECT token_hash FROM authvora_tenant_invites').get())
    assert.equal(defined(row).token_hash, sha256(invite.token))
    const bytes = readFileSync(databaseUrl.slice('sqlite:'.length))
    assert.equal(bytes.includes(Buffer.from(invite.token)), false)
  } finally {
    await auth.close().catch(() => {})
    rmSync(dir, { recursive: true, force: true })
  }
})

test('personal tenant can be skipped, and tenancy routes stay disabled until the feature is on', async () => {
  const skipped = open({ createPersonalTenantOnSignup: false })
  const off = open({ features: [] })
  const cookieAuth = open({ authMode: 'cookie' })
  try {
    const ada = await skipped.users.signup(signupInput())
    assert.equal(ada.tenantId, null)
    assert.equal(ada.role, null)
    assert.equal(claimsOf(ada.accessToken).tid, undefined)
    assert.deepEqual(await skipped.tenants.list(ada.accessToken), { tenants: [] })
    const created = await skipped.tenants.create(ada.accessToken, { name: 'Studio' })
    const refreshed = await skipped.sessions.refresh(ada.refreshToken)
    assert.equal(refreshed.tenantId, created.tenant.id)
    assert.equal(refreshed.role, 'owner')

    const handler = createAuthvoraHandler({ authvora: off })
    const blocked = await bodyOf(await call(handler, 'POST', '/v1/tenants', { name: 'Nope' }))
    assert.equal(blocked.status, 404)
    assert.equal(blocked.body.code, 'FEATURE_DISABLED')
    const field = await rejected(off.users.signup(signupInput('ada@example.com', { inviteToken: 'present' })))
    assert.equal(field.code, 'FEATURE_DISABLED')

    const cookies = createAuthvoraHandler({ authvora: cookieAuth })
    const signup = await call(cookies, 'POST', '/v1/signup', signupInput('cookie@example.com'), { 'x-authvora-csrf': '1' })
    assert.equal(signup.status, 201)
    const header = signup.headers.getSetCookie().map((line) => line.split(';')[0]).join('; ')
    const denied = await bodyOf(await call(cookies, 'POST', '/v1/tenants', { name: 'Studio' }, { cookie: header }))
    assert.equal(denied.status, 403)
    assert.equal(denied.body.code, 'CSRF_FAILED')
    const listed = await bodyOf(await call(cookies, 'GET', '/v1/tenants', undefined, { cookie: header }))
    assert.equal(listed.status, 200)
    assert.equal(listed.body.tenants.length, 1)
  } finally {
    await skipped.close()
    await off.close()
    await cookieAuth.close()
  }
})

test('invites, roles, transfer, and the active tenant header', async () => {
  const events: AuthvoraEvent[] = []
  const { dir, databaseUrl } = fileDatabase()
  const auth = open({
    storage: { databaseUrl },
    hooks: { onEvent: (event) => {
        events.push(event)
      } },
  })
  const handler = createAuthvoraHandler({ authvora: auth })
  try {
    const signup = await bodyOf(await call(handler, 'POST', '/v1/signup', signupInput()))
    assert.equal(signup.status, 201)
    const ada = signup.body
    assert.equal(ada.role, 'owner')
    const studio = await bodyOf(await call(handler, 'POST', '/v1/tenants', { name: 'Studio' }, bearer(ada.accessToken)))
    assert.equal(studio.status, 201)
    const renamed = await bodyOf(
      await call(handler, 'PATCH', `/v1/tenants/${ada.tenantId}`, { name: 'Atelier' }, bearer(ada.accessToken)),
    )
    assert.equal(renamed.status, 200)
    assert.equal(renamed.body.tenant.name, 'Atelier')
    assert.equal(renamed.body.canInviteMembers, true)

    const switched = await bodyOf(
      await call(handler, 'POST', '/v1/verify', {}, { ...bearer(ada.accessToken), 'x-authvora-tenant-id': studio.body.tenant.id }),
    )
    assert.equal(switched.status, 200)
    assert.equal(switched.body.tenantId, studio.body.tenant.id)
    assert.equal(switched.body.role, 'owner')
    const missing = await bodyOf(
      await call(handler, 'POST', '/v1/verify', {}, { ...bearer(ada.accessToken), 'x-authvora-tenant-id': 'missing-tenant' }),
    )
    assert.equal(missing.status, 404)
    assert.equal(missing.body.code, 'TENANT_NOT_FOUND')
    const refreshed = await auth.sessions.refresh(ada.refreshToken)
    assert.equal(refreshed.tenantId, ada.tenantId)
    assert.equal(claimsOf(refreshed.accessToken).tid, ada.tenantId)

    const self = await bodyOf(await call(handler, 'POST', `/v1/tenants/${ada.tenantId}/invites`, { email: 'ada@example.com' }, bearer(ada.accessToken)))
    assert.equal(self.status, 400)
    const invite = await bodyOf(
      await call(handler, 'POST', `/v1/tenants/${ada.tenantId}/invites`, { email: 'grace@example.com' }, bearer(ada.accessToken)),
    )
    assert.equal(invite.status, 201)
    assert.equal(JSON.stringify(events).includes(invite.body.token), false)
    const mismatch = await bodyOf(
      await call(handler, 'POST', '/v1/signup', signupInput('bob@example.com', { inviteToken: invite.body.token })),
    )
    assert.equal(mismatch.status, 403)
    assert.equal(mismatch.body.code, 'INVITE_EMAIL_MISMATCH')
    const bobLogin = await bodyOf(await call(handler, 'POST', '/v1/login', { email: 'bob@example.com', password: PASSWORD }))
    assert.equal(bobLogin.status, 401)
    assert.equal(bobLogin.body.code, 'INVALID_CREDENTIALS')
    const pending = await bodyOf(await call(handler, 'GET', `/v1/tenants/${ada.tenantId}/members`, undefined, bearer(ada.accessToken)))
    assert.equal(pending.body.invites.some((item: { email: string; status: string }) => item.email === 'grace@example.com' && item.status === 'pending'), true)

    const graceSignup = await bodyOf(
      await call(handler, 'POST', '/v1/signup', signupInput('grace@example.com', { inviteToken: invite.body.token })),
    )
    assert.equal(graceSignup.status, 201)
    const grace = graceSignup.body
    assert.equal(grace.tenantId, ada.tenantId)
    assert.equal(grace.role, 'member')
    assert.equal(claimsOf(grace.accessToken).tid, ada.tenantId)
    assert.equal(claimsOf(grace.accessToken).role, undefined)
    const graceList = await auth.tenants.list(grace.accessToken)
    assert.equal(graceList.tenants.length, 2)
    assert.equal(defined(graceList.tenants.find((tenant) => tenant.id === ada.tenantId)).isFounder, false)
    const personal = graceList.tenants.find((tenant) => tenant.id !== ada.tenantId)
    const forbidden = await bodyOf(
      await call(handler, 'POST', '/v1/verify', {}, { ...bearer(ada.accessToken), 'x-authvora-tenant-id': defined(personal).id }),
    )
    assert.equal(forbidden.status, 403)
    assert.equal(forbidden.body.code, 'TENANT_FORBIDDEN')
    const memberInvite = await bodyOf(
      await call(handler, 'POST', `/v1/tenants/${ada.tenantId}/invites`, { email: 'sam@example.com' }, bearer(grace.accessToken)),
    )
    assert.equal(memberInvite.status, 403)
    assert.equal(memberInvite.body.code, 'TENANT_FORBIDDEN')
    const again = await bodyOf(
      await call(handler, 'POST', `/v1/tenants/${ada.tenantId}/invites`, { email: 'grace@example.com' }, bearer(ada.accessToken)),
    )
    assert.equal(again.status, 409)
    assert.equal(again.body.code, 'ALREADY_MEMBER')

    const promoted = await bodyOf(
      await call(handler, 'PATCH', `/v1/tenants/${ada.tenantId}/members/${grace.user.id}`, { role: 'owner' }, bearer(ada.accessToken)),
    )
    assert.equal(promoted.status, 200)
    assert.equal(promoted.body.member.role, 'owner')
    const samInvite = await bodyOf(
      await call(handler, 'POST', `/v1/tenants/${ada.tenantId}/invites`, { email: 'sam@example.com' }, bearer(grace.accessToken)),
    )
    assert.equal(samInvite.status, 201)
    const resent = await bodyOf(
      await call(
        handler,
        'POST',
        `/v1/tenants/${ada.tenantId}/invites/${samInvite.body.invite.id}/resend`,
        {},
        bearer(ada.accessToken),
      ),
    )
    assert.equal(resent.status, 200)
    assert.notEqual(resent.body.token, samInvite.body.token)
    assert.equal(events.some((event) => event.event === 'invite.created' && event.reason === 'resend'), true)
    const stale = await bodyOf(await call(handler, 'POST', '/v1/signup', signupInput('sam@example.com', { inviteToken: samInvite.body.token })))
    assert.equal(stale.status, 400)
    assert.equal(stale.body.code, 'INVITE_INVALID')
    const sam = await bodyOf(await call(handler, 'POST', '/v1/signup', signupInput('sam@example.com', { inviteToken: resent.body.token })))
    assert.equal(sam.status, 201)
    assert.equal(sam.body.tenantId, ada.tenantId)
    assert.equal(sam.body.role, 'member')

    const patInvite = await bodyOf(
      await call(handler, 'POST', `/v1/tenants/${ada.tenantId}/invites`, { email: 'pat@example.com' }, bearer(ada.accessToken)),
    )
    const revoked = await bodyOf(
      await call(handler, 'POST', `/v1/tenants/${ada.tenantId}/invites/${patInvite.body.invite.id}/revoke`, {}, bearer(ada.accessToken)),
    )
    assert.equal(revoked.status, 200)
    const revokedSignup = await bodyOf(
      await call(handler, 'POST', '/v1/signup', signupInput('pat@example.com', { inviteToken: patInvite.body.token })),
    )
    assert.equal(revokedSignup.status, 400)
    assert.equal(revokedSignup.body.code, 'INVITE_INVALID')

    const early = await bodyOf(
      await call(handler, 'POST', `/v1/tenants/${ada.tenantId}/transfer-founder`, { userId: grace.user.id }, bearer(grace.accessToken)),
    )
    assert.equal(early.status, 403)
    assert.equal(early.body.code, 'TENANT_FORBIDDEN')
    const transferred = await bodyOf(
      await call(handler, 'POST', `/v1/tenants/${ada.tenantId}/transfer-founder`, { userId: grace.user.id }, bearer(ada.accessToken)),
    )
    assert.equal(transferred.status, 200)
    assert.equal(transferred.body.isFounder, false)
    const founder = await bodyOf(await call(handler, 'GET', `/v1/tenants/${ada.tenantId}`, undefined, bearer(grace.accessToken)))
    assert.equal(founder.body.isFounder, true)
    assert.equal(founder.body.tenant.founderUserId, grace.user.id)
    const demoteFounder = await bodyOf(
      await call(handler, 'PATCH', `/v1/tenants/${ada.tenantId}/members/${grace.user.id}`, { role: 'member' }, bearer(grace.accessToken)),
    )
    assert.equal(demoteFounder.status, 403)
    const removeOwner = await bodyOf(
      await call(handler, 'DELETE', `/v1/tenants/${ada.tenantId}/members/${ada.user.id}`, {}, bearer(grace.accessToken)),
    )
    assert.equal(removeOwner.status, 400)
    assert.equal(removeOwner.body.code, 'CANNOT_REMOVE_OWNER')
    const demoted = await bodyOf(
      await call(handler, 'PATCH', `/v1/tenants/${ada.tenantId}/members/${ada.user.id}`, { role: 'member' }, bearer(grace.accessToken)),
    )
    assert.equal(demoted.status, 200)
    const removed = await bodyOf(
      await call(handler, 'DELETE', `/v1/tenants/${ada.tenantId}/members/${ada.user.id}`, {}, bearer(grace.accessToken)),
    )
    assert.equal(removed.status, 200)
    assert.equal(removed.body.ok, true)
    const tokens = [invite.body.token, samInvite.body.token, resent.body.token, patInvite.body.token]
    await auth.close()
    const bytes = readFileSync(databaseUrl.slice('sqlite:'.length))
    for (const token of tokens) assert.equal(bytes.includes(Buffer.from(token)), false)
  } finally {
    await auth.close().catch(() => {})
    rmSync(dir, { recursive: true, force: true })
  }
})

test('invite permission follows the hook, including a revoke at accept time', async () => {
  let allowed = false
  const blocked = open({ hooks: { canInviteMembers: () => allowed } })
  let openGate = true
  const gated = open({ hooks: { canInviteMembers: () => openGate } })
  const members = open({ hooks: { canInviteMembers: () => true } })
  try {
    const ada = await blocked.users.signup(signupInput())
    const denied = await rejected(blocked.tenants.invite(ada.accessToken, present(ada.tenantId), { email: 'grace@example.com' }))
    assert.equal(denied.code, 'INVITE_NOT_ALLOWED')
    allowed = true
    const created = await blocked.tenants.invite(ada.accessToken, present(ada.tenantId), { email: 'grace@example.com' })
    assert.equal(typeof created.token, 'string')

    const owner = await gated.users.signup(signupInput('owner@example.com'))
    const invite = await gated.tenants.invite(owner.accessToken, present(owner.tenantId), { email: 'grace@example.com' })
    openGate = false
    const revoked = await rejected(gated.users.signup(signupInput('grace@example.com', { inviteToken: invite.token })))
    assert.equal(revoked.code, 'INVITE_NOT_ALLOWED')
    openGate = true
    const stale = await rejected(gated.users.signup(signupInput('grace@example.com', { inviteToken: invite.token })))
    assert.equal(stale.code, 'INVITE_INVALID')

    const host = await members.users.signup(signupInput('host@example.com'))
    const pending = await members.tenants.invite(host.accessToken, present(host.tenantId), { email: 'member@example.com' })
    const member = await members.users.signup(signupInput('member@example.com', { inviteToken: pending.token }))
    assert.equal(member.role, 'member')
    const byMember = await members.tenants.invite(member.accessToken, present(host.tenantId), { email: 'next@example.com' })
    assert.equal(byMember.invite.email, 'next@example.com')
  } finally {
    await blocked.close()
    await gated.close()
    await members.close()
  }
})

test('canInviteMembers tells a new invite from an accept', async () => {
  const checks: CanInviteMembersCheck[] = []
  const auth = open({
    hooks: {
      canInviteMembers(_tenantId, _actor, check) {
        assert.ok(check)
        checks.push(check)
        return true
      },
    },
  })
  try {
    const ada = await auth.users.signup(signupInput('gate@example.com'))
    const created = await auth.tenants.invite(ada.accessToken, present(ada.tenantId), { email: 'grace@example.com' })
    assert.deepEqual(checks.at(-1), { action: 'invite' })
    const grace = await auth.users.signup(signupInput('grace@example.com'))
    await auth.tenants.acceptInvite(grace.accessToken, created.token)
    assert.ok(checks.some((check) => check.action === 'accept' && check.inviteId === created.invite.id))
  } finally {
    await auth.close()
  }
})

test('an invite expires after 48 hours and an existing member can accept', async () => {
  const time = clock()
  const auth = open({ now: () => time.now() })
  try {
    const ada = await auth.users.signup(signupInput())
    const sam = await auth.users.signup(signupInput('sam@example.com'))
    const invite = await auth.tenants.invite(ada.accessToken, present(ada.tenantId), { email: 'sam@example.com' })
    const accepted = await auth.tenants.acceptInvite(sam.accessToken, invite.token)
    assert.equal(accepted.tenant.id, ada.tenantId)
    assert.equal(accepted.role, 'member')
    const reused = await rejected(auth.tenants.acceptInvite(sam.accessToken, invite.token))
    assert.equal(reused.code, 'INVITE_INVALID')

    const expiring = await auth.tenants.invite(ada.accessToken, present(ada.tenantId), { email: 'late@example.com' })
    time.advance(HOUR + 1000)
    const access = await auth.sessions.refresh(ada.refreshToken)
    assert.equal(access.role, 'owner')
    const late = await auth.users.signup(signupInput('late@example.com'))
    const rejectedInvite = await rejected(auth.tenants.acceptInvite(late.accessToken, expiring.token))
    assert.equal(rejectedInvite.code, 'INVITE_EXPIRED')
  } finally {
    await auth.close()
  }
})

test('invite-only signup redeems a password invite and rejects a missing token', async () => {
  const { dir, databaseUrl } = fileDatabase()
  const owner = open({ storage: { databaseUrl } })
  let locked
  try {
    const ada = await owner.users.signup(signupInput())
    const invite = await owner.tenants.invite(ada.accessToken, present(ada.tenantId), { email: 'grace@example.com' })
    await owner.close()
    locked = open({ storage: { databaseUrl }, signupMode: 'inviteOnly' })
    const missing = await rejected(locked.users.signup(signupInput('grace@example.com')))
    assert.equal(missing.code, 'SIGNUP_INVITE_ONLY')
    const grace = await locked.users.signup(signupInput('grace@example.com', { inviteToken: invite.token }))
    assert.equal(grace.tenantId, ada.tenantId)
    assert.equal(grace.role, 'member')
  } finally {
    await owner.close().catch(() => {})
    if (locked) await locked.close()
    rmSync(dir, { recursive: true, force: true })
  }
})

test('toPayvoraAuthenticate maps the tenant and leaves platform admin separate', () => {
  const user = { isAdmin: false }
  assert.deepEqual(toPayvoraAuthenticate({ user, tenantId: 'tenant-1', role: 'owner', isFounder: false }), {
    accountId: 'tenant-1',
    isOwner: true,
    isAdmin: false,
  })
  assert.deepEqual(toPayvoraAuthenticate({ user: { isAdmin: true }, tenantId: 'tenant-1', role: 'member', isFounder: false }), {
    accountId: 'tenant-1',
    isOwner: false,
    isAdmin: true,
  })
  assert.deepEqual(toPayvoraAuthenticate({ user, tenantId: 'tenant-1', role: 'member', isFounder: true }), {
    accountId: 'tenant-1',
    isOwner: true,
    isAdmin: false,
  })
  assert.throws(() => toPayvoraAuthenticate({ user, tenantId: '  ', role: 'owner' }), (error: unknown) => error instanceof AuthvoraError && error.code === 'INVALID_INPUT')
  assert.deepEqual(toPayvoraAuthenticate({ user, tenantId: 'tenant-1', role: null, isFounder: true }), {
    accountId: 'tenant-1',
    isOwner: true,
    isAdmin: false,
  })
})

test('invite email match ignores case, and a later login does not keep the invite tenant', async () => {
  const created: string[] = []
  const auth = open({
    hooks: {
      onTenantCreated: (tenant) => {
        created.push(tenant.id)
      },
    },
  })
  try {
    const ada = await auth.users.signup(signupInput())
    const invite = await auth.tenants.invite(ada.accessToken, present(ada.tenantId), { email: 'Grace@Example.com' })
    const grace = await auth.users.signup(signupInput('grace@example.com', { inviteToken: invite.token }))
    assert.equal(grace.tenantId, ada.tenantId)
    assert.equal(grace.role, 'member')
    const listed = await auth.tenants.list(grace.accessToken)
    const personal = listed.tenants.find((tenant) => tenant.id !== ada.tenantId)
    assert.equal(defined(personal).isFounder, true)
    assert.equal(created.includes(defined(personal).id), true)
    const login = await auth.users.login({ email: 'grace@example.com', password: PASSWORD })
    assert.equal(login.tenantId, defined(personal).id)
    assert.equal(login.role, 'owner')
    assert.notEqual(login.tenantId, ada.tenantId)

    const bob = await auth.users.signup(signupInput('bob@example.com'))
    const pending = await auth.tenants.invite(ada.accessToken, present(ada.tenantId), { email: 'Sam@Example.com' })
    const mismatch = await rejected(auth.tenants.acceptInvite(bob.accessToken, pending.token))
    assert.equal(mismatch.code, 'INVITE_EMAIL_MISMATCH')
    const page = await auth.tenants.members(ada.accessToken, present(ada.tenantId))
    assert.equal(page.invites.some((item) => item.email === 'sam@example.com' && item.status === 'pending'), true)
    const sam = await auth.users.signup(signupInput('SAM@example.com', { inviteToken: pending.token }))
    assert.equal(sam.tenantId, ada.tenantId)
    assert.equal(sam.role, 'member')
  } finally {
    await auth.close()
  }
})

test('email OTP signup creates a personal tenant', async () => {
  const mailer = createFakeMailer()
  const created: string[] = []
  const auth = open({
    features: ['tenancy', 'email-otp'],
    loginMethods: ['email_otp'],
    emailOtpAllowSignup: true,
    hooks: {
      sendMail: (message) => mailer.sendMail(message),
      onTenantCreated: (tenant) => {
        created.push(tenant.id)
      },
    },
  })
  try {
    await auth.emailOtp.request('ada@example.com')
    const code = defined(mailer.messages.at(-1)).data.token
    const session = await auth.emailOtp.verify({ email: 'ada@example.com', code, acceptedTermsAndPrivacy: true })
    assert.equal(session.role, 'owner')
    assert.equal(session.tenantId, created[0])
    assert.equal(claimsOf(session.accessToken).tid, session.tenantId)
  } finally {
    await auth.close()
  }
})

test('resolveActiveTenant can clear the session tenant or fall back when the pick is inaccessible', async () => {
  const cleared = open({ hooks: { resolveActiveTenant: () => null } })
  const fallback = open({ hooks: { resolveActiveTenant: () => 'not-this-tenant' } })
  try {
    const ada = await cleared.users.signup(signupInput())
    assert.equal(ada.tenantId, null)
    const listed = await cleared.tenants.list(ada.accessToken)
    assert.equal(listed.tenants.length, 1)
    assert.equal(listed.tenants[0].isFounder, true)

    const other = await fallback.users.signup(signupInput('ada@example.com'))
    assert.equal(other.role, 'owner')
    assert.notEqual(other.tenantId, 'not-this-tenant')
    assert.equal(claimsOf(other.accessToken).tid, other.tenantId)
  } finally {
    await cleared.close()
    await fallback.close()
  }
})

test('onInviteAccepted can setRole before acceptInvite resolves', { timeout: 8_000 }, async () => {
  const auth = open({
    hooks: {
      async onInviteAccepted(input) {
        const member = await auth.sessions.create({ userId: input.userId })
        try {
          const access = await auth.tenants.get(member.accessToken, input.tenantId)
          const founder = await auth.sessions.create({ userId: access.tenant.founderUserId })
          try {
            await auth.tenants.setRole(founder.accessToken, input.tenantId, input.userId, 'owner')
          } finally {
            await auth.sessions.revoke(founder.sessionId)
          }
        } finally {
          await auth.sessions.revoke(member.sessionId)
        }
      },
    },
  })
  try {
    const ada = await auth.users.signup(signupInput('ada@example.com'))
    const bea = await auth.users.signup(signupInput('bea@example.com'))
    const invite = await auth.tenants.invite(ada.accessToken, present(ada.tenantId), { email: 'bea@example.com' })
    const accepted = await auth.tenants.acceptInvite(bea.accessToken, invite.token)
    assert.equal(accepted.role, 'owner')
    assert.equal(accepted.tenant.id, ada.tenantId)
    const stored = await auth.tenants.get(bea.accessToken, present(ada.tenantId))
    assert.equal(stored.role, 'owner')
  } finally {
    await auth.close()
  }
})
