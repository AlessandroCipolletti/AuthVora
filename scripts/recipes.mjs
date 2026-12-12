import { createAuthvoraHandler } from 'authvora/http'
import { createAuthvora } from 'authvora/server'
import { createFakeMailer } from 'authvora/testing'

const SECRET = 'recipe-jwt-secret-with-enough-entropy-01'

function base(extra) {
  return {
    storage: { databaseUrl: 'sqlite::memory:' },
    autoMigrate: true,
    mode: 'test',
    featureEnv: null,
    loginMethods: ['password'],
    jwtSecret: SECRET,
    bcryptCost: 4,
    authMode: 'bearer',
    ...extra,
  }
}

async function passwordSignupLogin() {
  const auth = createAuthvora(base())
  try {
    const handler = createAuthvoraHandler({ authvora: auth })
    const signup = await handler(
      new Request('http://127.0.0.1/v1/signup', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          email: 'ada@example.com',
          password: 'Password1',
          acceptedTermsAndPrivacy: true,
        }),
      }),
    )
    if (signup.status !== 201) throw new Error('signup')
    const created = await signup.json()
    if (!created.accessToken || created.user.emailVerifiedAt !== null) throw new Error('signup')

    const login = await handler(
      new Request('http://127.0.0.1/v1/login', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ email: 'ada@example.com', password: 'Password1' }),
      }),
    )
    if (login.status !== 200) throw new Error('login')
    const session = await login.json()
    const verified = await auth.sessions.verifyAccess(session.accessToken)
    if (verified.user.id !== session.user.id) throw new Error('verify')
    const refreshed = await auth.sessions.refresh(session.refreshToken)
    if (refreshed.refreshToken === session.refreshToken) throw new Error('refresh')
    await auth.sessions.logout(refreshed.accessToken)
  } finally {
    await auth.close()
  }
}

async function verifyAndLogin() {
  const mailer = createFakeMailer()
  const auth = createAuthvora(
    base({
      features: ['email-verification'],
      hooks: { sendMail: (message) => mailer.sendMail(message) },
    }),
  )
  try {
    const handler = createAuthvoraHandler({ authvora: auth })
    const signup = await handler(
      new Request('http://127.0.0.1/v1/signup', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          email: 'ada@example.com',
          password: 'Password1',
          acceptedTermsAndPrivacy: true,
        }),
      }),
    )
    if (signup.status !== 201) throw new Error('signup')
    const created = await signup.json()
    if (created.user.emailVerifiedAt !== null) throw new Error('signup')
    const token = mailer.messages.find((message) => message.type === 'email_verification')?.data.token
    if (!token) throw new Error('mail')
    const confirm = await handler(
      new Request('http://127.0.0.1/v1/email/confirm', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ token }),
      }),
    )
    if (confirm.status !== 200) throw new Error('confirm')
    const confirmed = await confirm.json()
    if (typeof confirmed.user.emailVerifiedAt !== 'string') throw new Error('confirm')
    const login = await handler(
      new Request('http://127.0.0.1/v1/login', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ email: 'ada@example.com', password: 'Password1' }),
      }),
    )
    if (login.status !== 200) throw new Error('login')
    const session = await login.json()
    if (typeof session.user.emailVerifiedAt !== 'string') throw new Error('login')
  } finally {
    await auth.close()
  }
}

async function requestReset() {
  const mailer = createFakeMailer()
  const auth = createAuthvora(
    base({
      features: ['password-reset'],
      hooks: { sendMail: (message) => mailer.sendMail(message) },
    }),
  )
  try {
    const handler = createAuthvoraHandler({ authvora: auth })
    const signup = await handler(
      new Request('http://127.0.0.1/v1/signup', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          email: 'ada@example.com',
          password: 'Password1',
          acceptedTermsAndPrivacy: true,
        }),
      }),
    )
    if (signup.status !== 201) throw new Error('signup')
    const created = await signup.json()
    const requested = await handler(
      new Request('http://127.0.0.1/v1/password/request-reset', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ email: 'ada@example.com' }),
      }),
    )
    if (requested.status !== 200) throw new Error('request-reset')
    const unknown = await handler(
      new Request('http://127.0.0.1/v1/password/request-reset', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ email: 'missing@example.com' }),
      }),
    )
    if (unknown.status !== 200) throw new Error('request-reset')
    const knownBody = await requested.json()
    const unknownBody = await unknown.json()
    if (knownBody.message !== unknownBody.message) throw new Error('request-reset')
    const token = mailer.messages.find((message) => message.type === 'password_reset')?.data.token
    if (!token) throw new Error('mail')
    const reset = await handler(
      new Request('http://127.0.0.1/v1/password/reset', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ token, password: 'Password2' }),
      }),
    )
    if (reset.status !== 200) throw new Error('reset')
    const refresh = await handler(
      new Request('http://127.0.0.1/v1/refresh', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ refreshToken: created.refreshToken }),
      }),
    )
    if (refresh.status !== 401) throw new Error('revoke')
    const login = await handler(
      new Request('http://127.0.0.1/v1/login', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ email: 'ada@example.com', password: 'Password2' }),
      }),
    )
    if (login.status !== 200) throw new Error('login')
  } finally {
    await auth.close()
  }
}

const scenarios = [
  ['password-signup-login', passwordSignupLogin],
  ['verify-and-login', verifyAndLogin],
  ['request-reset', requestReset],
]

for (const [name, run] of scenarios) {
  try {
    await run()
    console.log(`${name} ok`)
  } catch (error) {
    const code = error && typeof error === 'object' && 'code' in error ? String(error.code) : ''
    console.error(`${name} failed${code ? ` (${code})` : ''}`)
    process.exitCode = 1
  }
}
