import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import test from 'node:test'
import { createAuthvoraHandler } from 'authvora/http'
import { createAuthvora, type AuthvoraConfigInput, type AuthvoraEvent, type SignupInput } from 'authvora/server'
import { createFakeMailer } from 'authvora/testing'
import { present, rejected, type AuthHandler } from './support.ts'

for (const key of Object.keys(process.env)) {
  if (/^AUTHVORA_(GOOGLE|FACEBOOK|GITHUB|APPLE|OAUTH|TOTP|WEBAUTHN|EMAIL_OTP|PUBLIC|LOG|MCP)_/.test(key)) delete process.env[key]
}

const SECRET = 'test-secret-test-secret-test-secret'
const PASSWORD = 'Password1'

function clock(start = '2026-01-01T00:00:00.000Z') {
  let now = Date.parse(start)
  return {
    now: () => new Date(now),
    advance(ms: number) {
      now += ms
    },
  }
}

function openChange(overrides: Partial<AuthvoraConfigInput> = {}) {
  const mailer = createFakeMailer()
  const events: AuthvoraEvent[] = []
  const time = clock()
  const auth = createAuthvora({
    storage: { databaseUrl: 'sqlite::memory:' },
    features: ['email-change'],
    featureEnv: null,
    mode: 'test',
    loginMethods: ['password'],
    secondFactors: [],
    jwtSecret: SECRET,
    autoMigrate: true,
    bcryptCost: 4,
    authMode: 'bearer',
    requireAcceptedTerms: true,
    now: time.now,
    oauth: {},
    hooks: {
      sendMail: (message) => mailer.sendMail(message),
      onEvent: (event) => {
        events.push(event)
      },
    },
    ...overrides,
  } as AuthvoraConfigInput)
  return { auth, mailer, events, time }
}

function signupInput(email = 'ada@example.com'): SignupInput {
  return { email, password: PASSWORD, acceptedTermsAndPrivacy: true, firstName: 'Ada' }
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

function tokenOf(mailer: ReturnType<typeof createFakeMailer>, type = 'email_change'): string {
  const message = [...mailer.messages].reverse().find((item) => item.type === type)
  assert.ok(message, type)
  return present(message.data.token)
}

test('request, notice, and confirm move the address and revoke sessions', async () => {
  const { auth, mailer, events } = openChange()
  try {
    const handler = createAuthvoraHandler({ authvora: auth })
    const session = await auth.users.signup(signupInput())
    const requested = await post(handler, '/v1/email/change', {
      email: 'Ada.New@Example.com',
      currentPassword: PASSWORD,
    }, { authorization: `Bearer ${session.accessToken}` })
    assert.equal(requested.status, 200)
    const change = mailer.messages.find((message) => message.type === 'email_change')
    const notice = mailer.messages.find((message) => message.type === 'email_change_notice')
    assert.equal(change?.to, 'ada.new@example.com')
    assert.equal(typeof change?.data.token, 'string')
    assert.equal(notice?.to, 'ada@example.com')
    assert.equal(notice?.data.token, undefined)
    assert.equal(notice?.data.newEmail, 'ada.new@example.com')
    const requestedEvent = events.find((event) => event.event === 'email.change_requested')
    assert.equal(requestedEvent?.email, undefined)
    assert.equal(JSON.stringify(requestedEvent).includes(present(change?.data.token)), false)
    const during = await auth.users.login({ email: 'ada@example.com', password: PASSWORD })
    assert.equal(during.user.email, 'ada@example.com')
    assert.equal((await auth.sessions.verifyAccess(session.accessToken)).user.email, 'ada@example.com')
    const confirm = await post(handler, '/v1/email/change/confirm', { token: present(change?.data.token) })
    assert.equal(confirm.status, 200)
    assert.equal((await confirm.json()).ok, true)
    const changed = events.find((event) => event.event === 'email.changed')
    assert.equal(changed?.userId, session.user.id)
    assert.equal(changed?.email, 'ada.new@example.com')
    const revoked = await rejected(auth.sessions.verifyAccess(session.accessToken))
    assert.equal(revoked.code, 'SESSION_REVOKED')
    const oldLogin = await rejected(auth.users.login({ email: 'ada@example.com', password: PASSWORD }))
    assert.equal(oldLogin.code, 'INVALID_CREDENTIALS')
    const next = await auth.users.login({ email: 'ada.new@example.com', password: PASSWORD })
    assert.equal(next.user.email, 'ada.new@example.com')
    assert.equal(typeof next.user.emailVerifiedAt, 'string')
  } finally {
    await auth.close()
  }
})

test('bad, expired, reused, and replaced tokens fail, and cooldown blocks a second request', async () => {
  const { auth, mailer, time } = openChange()
  try {
    const session = await auth.users.signup(signupInput())
    await auth.email.requestChange(session.accessToken, { email: 'first@example.com', currentPassword: PASSWORD })
    const first = tokenOf(mailer)
    const again = await rejected(auth.email.requestChange(session.accessToken, { email: 'second@example.com', currentPassword: PASSWORD }))
    assert.equal(again.code, 'RESEND_COOLDOWN')
    time.advance(60_000)
    await auth.email.requestChange(session.accessToken, { email: 'second@example.com', currentPassword: PASSWORD })
    const second = tokenOf(mailer)
    const replaced = await rejected(auth.email.confirmChange({ token: first }))
    assert.equal(replaced.code, 'INVALID_EMAIL_CHANGE_TOKEN')
    const missing = await rejected(auth.email.confirmChange({ token: 'not-a-real-token-value-here' }))
    assert.equal(missing.code, 'INVALID_EMAIL_CHANGE_TOKEN')
    time.advance(24 * 3_600_000)
    const expired = await rejected(auth.email.confirmChange({ token: second }))
    assert.equal(expired.code, 'INVALID_EMAIL_CHANGE_TOKEN')
    time.advance(-24 * 3_600_000)
    await auth.email.confirmChange({ token: second })
    const reused = await rejected(auth.email.confirmChange({ token: second }))
    assert.equal(reused.code, 'INVALID_EMAIL_CHANGE_TOKEN')
    assert.equal((await auth.users.get(session.user.id))?.email, 'second@example.com')
  } finally {
    await auth.close()
  }
})

test('a password account requires the current password and a taken address is refused', async () => {
  const { auth, mailer } = openChange()
  try {
    const session = await auth.users.signup(signupInput())
    await auth.users.signup(signupInput('taken@example.com'))
    const same = await rejected(auth.email.requestChange(session.accessToken, { email: 'ada@example.com', currentPassword: PASSWORD }))
    assert.equal(same.code, 'INVALID_INPUT')
    const taken = await rejected(auth.email.requestChange(session.accessToken, { email: 'taken@example.com', currentPassword: PASSWORD }))
    assert.equal(taken.code, 'EMAIL_IN_USE')
    const missing = await rejected(auth.email.requestChange(session.accessToken, { email: 'next@example.com' }))
    assert.equal(missing.code, 'INVALID_INPUT')
    const wrong = await rejected(auth.email.requestChange(session.accessToken, { email: 'next@example.com', currentPassword: 'Wrongpass1' }))
    assert.equal(wrong.code, 'INVALID_CREDENTIALS')
    assert.equal(mailer.messages.some((message) => message.type === 'email_change'), false)
    const requested = await auth.email.requestChange(session.accessToken, { email: 'next@example.com', currentPassword: PASSWORD })
    assert.equal(requested.ok, true)
    await auth.users.signup(signupInput('next@example.com'))
    const raced = await rejected(auth.email.confirmChange({ token: tokenOf(mailer) }))
    assert.equal(raced.code, 'EMAIL_IN_USE')
    assert.equal((await auth.users.get(session.user.id))?.email, 'ada@example.com')
  } finally {
    await auth.close()
  }
})

test('an account without a password can request a change from a live session', async () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'authvora-email-change-'))
  const databaseUrl = `sqlite:${path.join(dir, 'auth.sqlite')}`
  const { auth, mailer } = openChange({ storage: { databaseUrl } })
  try {
    const session = await auth.users.signup(signupInput())
    const db = new DatabaseSync(path.join(dir, 'auth.sqlite'))
    db.prepare('DELETE FROM authvora_user_passwords').run()
    db.close()
    await auth.email.requestChange(session.accessToken, { email: 'nopass@example.com' })
    await auth.email.confirmChange({ token: tokenOf(mailer) })
    assert.equal((await auth.users.get(session.user.id))?.email, 'nopass@example.com')
  } finally {
    await auth.close()
    rmSync(dir, { recursive: true, force: true })
  }
})

test('PATCH /v1/me does not write email', async () => {
  const { auth } = openChange()
  try {
    const handler = createAuthvoraHandler({ authvora: auth })
    const session = await auth.users.signup(signupInput())
    const patched = await handler(new Request('http://127.0.0.1/v1/me', {
      method: 'PATCH',
      headers: { 'content-type': 'application/json', authorization: `Bearer ${session.accessToken}` },
      body: JSON.stringify({ email: 'patched@example.com', firstName: 'Grace' }),
    }))
    assert.equal(patched.status, 400)
    const body = await patched.json()
    assert.equal(body.code, 'INVALID_INPUT')
    assert.match(body.message, /\/v1\/email\/change/)
    assert.equal((await auth.users.get(session.user.id))?.email, 'ada@example.com')
    assert.equal((await auth.users.get(session.user.id))?.firstName, 'Ada')
  } finally {
    await auth.close()
  }
})

test('feature off rejects the routes and the SDK', async () => {
  const { auth } = openChange({ features: [], hooks: {} })
  try {
    const handler = createAuthvoraHandler({ authvora: auth })
    const session = await auth.users.signup(signupInput())
    const sdk = await rejected(auth.email.requestChange(session.accessToken, { email: 'next@example.com', currentPassword: PASSWORD }))
    assert.equal(sdk.code, 'FEATURE_DISABLED')
    const confirm = await rejected(auth.email.confirmChange({ token: '0123456789abcdef0123456789abcdef' }))
    assert.equal(confirm.code, 'FEATURE_DISABLED')
    const route = await post(handler, '/v1/email/change', { email: 'next@example.com' }, { authorization: `Bearer ${session.accessToken}` })
    assert.equal(route.status, 404)
    assert.equal((await route.json()).code, 'FEATURE_DISABLED')
    const patched = await handler(new Request('http://127.0.0.1/v1/me', {
      method: 'PATCH',
      headers: { 'content-type': 'application/json', authorization: `Bearer ${session.accessToken}` },
      body: JSON.stringify({ email: 'patched@example.com' }),
    }))
    assert.equal(patched.status, 404)
    assert.equal((await patched.json()).code, 'FEATURE_DISABLED')
    assert.equal((await auth.users.get(session.user.id))?.email, 'ada@example.com')
  } finally {
    await auth.close()
  }
})

test('confirm of a disabled, blacklisted, or deleted user does not move the address', async () => {
  const { auth, mailer } = openChange({ features: ['email-change', 'account-lifecycle'] })
  try {
    const disabled = await auth.users.signup(signupInput('disabled@example.com'))
    await auth.email.requestChange(disabled.accessToken, { email: 'disabled-next@example.com', currentPassword: PASSWORD })
    await auth.users.disable(disabled.user.id)
    const disabledConfirm = await rejected(auth.email.confirmChange({ token: tokenOf(mailer) }))
    assert.equal(disabledConfirm.code, 'ACCOUNT_DISABLED')
    assert.equal((await auth.users.get(disabled.user.id))?.email, 'disabled@example.com')

    const blocked = await auth.users.signup(signupInput('blocked@example.com'))
    await auth.email.requestChange(blocked.accessToken, { email: 'blocked-next@example.com', currentPassword: PASSWORD })
    await auth.users.blacklist(blocked.user.id)
    const blockedConfirm = await rejected(auth.email.confirmChange({ token: tokenOf(mailer) }))
    assert.equal(blockedConfirm.code, 'ACCOUNT_DISABLED')
    assert.equal((await auth.users.get(blocked.user.id))?.email, 'blocked@example.com')

    const deleted = await auth.users.signup(signupInput('deleted@example.com'))
    await auth.email.requestChange(deleted.accessToken, { email: 'deleted-next@example.com', currentPassword: PASSWORD })
    await auth.users.softDelete(deleted.user.id)
    const deletedConfirm = await rejected(auth.email.confirmChange({ token: tokenOf(mailer) }))
    assert.equal(deletedConfirm.code, 'ACCOUNT_DISABLED')
    assert.equal((await auth.users.get(deleted.user.id))?.email, 'deleted@example.com')
  } finally {
    await auth.close()
  }
})

test('confirm clears a pending verification token', async () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'authvora-email-change-verify-'))
  const file = path.join(dir, 'auth.sqlite')
  const { auth, mailer } = openChange({
    storage: { databaseUrl: `sqlite:${file}` },
    features: ['email-change', 'email-verification'],
  })
  try {
    const session = await auth.users.signup(signupInput())
    assert.equal(typeof tokenOf(mailer, 'email_verification'), 'string')
    await auth.email.requestChange(session.accessToken, { email: 'verified-next@example.com', currentPassword: PASSWORD })
    await auth.email.confirmChange({ token: tokenOf(mailer) })
    const db = new DatabaseSync(file)
    const row = db.prepare('SELECT email, email_verified_at, email_verification_token_hash FROM authvora_users WHERE id = ?').get(session.user.id) as {
      email: string
      email_verified_at: string | null
      email_verification_token_hash: string | null
    }
    db.close()
    assert.equal(row.email, 'verified-next@example.com')
    assert.equal(typeof row.email_verified_at, 'string')
    assert.equal(row.email_verification_token_hash, null)
  } finally {
    await auth.close()
    rmSync(dir, { recursive: true, force: true })
  }
})

test('export includes the pending address and not the token', async () => {
  const { auth, mailer } = openChange({ features: ['email-change', 'account-lifecycle'] })
  try {
    const session = await auth.users.signup(signupInput())
    const before = await auth.users.exportGdpr(session.user.id)
    assert.equal(before.emailChange, null)
    await auth.email.requestChange(session.accessToken, { email: 'exported@example.com', currentPassword: PASSWORD })
    const exported = await auth.users.exportGdpr(session.user.id)
    assert.equal(exported.emailChange?.newEmail, 'exported@example.com')
    assert.equal(typeof exported.emailChange?.expiresAt, 'string')
    assert.equal(JSON.stringify(exported).includes(tokenOf(mailer)), false)
  } finally {
    await auth.close()
  }
})

test('bad confirms count when login abuse protection is on', async () => {
  const { auth } = openChange({
    features: ['email-change', 'login-abuse-protection'],
    loginAbuse: { maxFailures: 2, windowMinutes: 15 },
  })
  try {
    await auth.users.signup(signupInput())
    const first = await rejected(auth.email.confirmChange({ token: '0123456789abcdef0123456789abcdef' }, { ip: '203.0.113.8' }))
    assert.equal(first.code, 'INVALID_EMAIL_CHANGE_TOKEN')
    const locked = await rejected(auth.email.confirmChange({ token: '0123456789abcdef0123456789abcdef' }, { ip: '203.0.113.8' }))
    assert.equal(locked.code, 'RATE_LIMITED')
  } finally {
    await auth.close()
  }
})
