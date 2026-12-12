import { createAuthvoraHandler } from 'authvora/http'
import { createAuthvora } from 'authvora/server'
import { createFakeMailer, createFakeOAuth, createFakeWebAuthn, totpCode } from 'authvora/testing'

const SECRET = 'recipe-jwt-secret-with-enough-entropy-01'

function base(extra) {
  return {
    storage: { databaseUrl: 'sqlite::memory:' },
    autoMigrate: true,
    mode: 'test',
    featureEnv: null,
    loginMethods: ['password'],
    oauth: {},
    webauthn: {},
    totpPolicy: 'off',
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

async function loginMethods() {
  const auth = createAuthvora(
    base({
      features: ['oauth-google'],
      loginMethods: ['password', 'google'],
      oauth: {
        google: {
          clientId: 'google-client',
          clientSecret: 'google-secret',
          redirectUri: 'https://app.example/oauth/google/callback',
        },
      },
    }),
  )
  try {
    const report = auth.loginMethods.get()
    if (report.methods.join(',') !== 'password,google') throw new Error('discovery')
    if (report.oauth.google.configured !== true || report.oauth.facebook.enabled !== false) throw new Error('discovery')
    if (report.totpPolicy !== 'off') throw new Error('discovery')
    const handler = createAuthvoraHandler({ authvora: auth })
    const response = await handler(new Request('http://127.0.0.1/v1/login-methods'))
    if (response.status !== 200) throw new Error('discovery')
    const body = await response.json()
    if (body.methods.join(',') !== 'password,google') throw new Error('discovery')
  } finally {
    await auth.close()
  }
}

async function fakeGoogleLogin() {
  const fake = createFakeOAuth()
  fake.identify('google', {
    subject: 'google-subject-1',
    email: 'ada@example.com',
    emailVerified: true,
    givenName: 'Ada',
    familyName: 'Lovelace',
  })
  const auth = createAuthvora(
    base({
      features: ['oauth-google'],
      loginMethods: ['google'],
      oauth: {
        returnUrls: ['https://app.example/done'],
        google: {
          clientId: 'google-client',
          clientSecret: 'google-secret',
          redirectUri: 'https://app.example/oauth/google/callback',
        },
        transport: fake.transport,
      },
    }),
  )
  try {
    const handler = createAuthvoraHandler({ authvora: auth })
    const started = await handler(
      new Request('http://127.0.0.1/v1/oauth/google/authorize?acceptedTermsAndPrivacy=true'),
    )
    if (started.status !== 302) throw new Error('authorize')
    const location = started.headers.get('location')
    if (!location || !location.startsWith('https://accounts.google.com/')) throw new Error('authorize')
    const state = new URL(location).searchParams.get('state')
    if (!state) throw new Error('authorize')
    const callback = await handler(
      new Request(`http://127.0.0.1/v1/oauth/google/callback?code=auth-code&state=${encodeURIComponent(state)}`),
    )
    if (callback.status !== 200) throw new Error('callback')
    const pending = await callback.json()
    if (!pending.exchangeCode || pending.provider !== 'google') throw new Error('callback')
    const exchanged = await handler(
      new Request('http://127.0.0.1/v1/oauth/google/exchange', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ code: pending.exchangeCode }),
      }),
    )
    if (exchanged.status !== 200) throw new Error('exchange')
    const session = await exchanged.json()
    if (session.user.email !== 'ada@example.com' || !session.accessToken) throw new Error('exchange')
    const verified = await auth.sessions.verifyAccess(session.accessToken)
    if (verified.user.id !== session.user.id) throw new Error('verify')
  } finally {
    await auth.close()
  }
}

async function passkeyLogin() {
  const origin = 'https://app.example'
  const fake = createFakeWebAuthn({ origin })
  const auth = createAuthvora(
    base({
      features: ['passkeys'],
      loginMethods: ['passkey'],
      webauthn: { rpId: 'app.example', origin },
    }),
  )
  try {
    const handler = createAuthvoraHandler({ authvora: auth })
    const begin = await handler(
      new Request('http://127.0.0.1/v1/passkeys/register/begin', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ email: 'ada@example.com', acceptedTermsAndPrivacy: true }),
      }),
    )
    if (begin.status !== 200) throw new Error('register-begin')
    const credential = fake.register(await begin.json())
    const finish = await handler(
      new Request('http://127.0.0.1/v1/passkeys/register/finish', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(credential),
      }),
    )
    if (finish.status !== 200) throw new Error('register-finish')
    const session = await finish.json()
    if (session.user.email !== 'ada@example.com' || !session.accessToken) throw new Error('register-finish')
    const started = await handler(
      new Request('http://127.0.0.1/v1/passkeys/authenticate/begin', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: '{}',
      }),
    )
    if (started.status !== 200) throw new Error('authenticate-begin')
    const signed = await handler(
      new Request('http://127.0.0.1/v1/passkeys/authenticate/finish', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(fake.authenticate(await started.json(), { credentialId: credential.id })),
      }),
    )
    if (signed.status !== 200) throw new Error('authenticate-finish')
    const next = await signed.json()
    if (next.user.id !== session.user.id) throw new Error('authenticate-finish')
  } finally {
    await auth.close()
  }
}

async function totpEnrollAndVerify() {
  const pepper = 'totp-pepper-totp-pepper-totp-pepper-01'
  const auth = createAuthvora(
    base({
      features: ['totp'],
      loginMethods: ['password'],
      secondFactors: ['totp'],
      totpPolicy: 'optional',
      totpPepper: pepper,
    }),
  )
  try {
    const handler = createAuthvoraHandler({ authvora: auth })
    const signup = await handler(
      new Request('http://127.0.0.1/v1/signup', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ email: 'ada@example.com', password: 'Password1', acceptedTermsAndPrivacy: true }),
      }),
    )
    if (signup.status !== 201) throw new Error('signup')
    const created = await signup.json()
    const enroll = await handler(
      new Request('http://127.0.0.1/v1/mfa/totp/enroll/begin', {
        method: 'POST',
        headers: { authorization: `Bearer ${created.accessToken}`, 'content-type': 'application/json' },
        body: '{}',
      }),
    )
    if (enroll.status !== 200) throw new Error('enroll')
    const started = await enroll.json()
    const confirmed = await handler(
      new Request('http://127.0.0.1/v1/mfa/totp/enroll/confirm', {
        method: 'POST',
        headers: { authorization: `Bearer ${created.accessToken}`, 'content-type': 'application/json' },
        body: JSON.stringify({ code: totpCode(started.secret, new Date()) }),
      }),
    )
    if (confirmed.status !== 200) throw new Error('confirm')
    const recovery = await confirmed.json()
    if (!Array.isArray(recovery.recoveryCodes) || recovery.recoveryCodes.length !== 8) throw new Error('confirm')
    const login = await handler(
      new Request('http://127.0.0.1/v1/login', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ email: 'ada@example.com', password: 'Password1' }),
      }),
    )
    if (login.status !== 401) throw new Error('mfa')
    const challenged = await login.json()
    if (challenged.code !== 'MFA_REQUIRED' || challenged.accessToken) throw new Error('mfa')
    const verified = await handler(
      new Request('http://127.0.0.1/v1/mfa/totp/verify', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ mfaToken: challenged.mfaToken, code: totpCode(started.secret, new Date()) }),
      }),
    )
    if (verified.status !== 200) throw new Error('verify')
    const session = await verified.json()
    if (!session.accessToken || session.user.id !== created.user.id) throw new Error('verify')
  } finally {
    await auth.close()
  }
}

async function emailOtpLogin() {
  const mailer = createFakeMailer()
  const auth = createAuthvora(
    base({
      features: ['email-otp'],
      loginMethods: ['password', 'email_otp'],
      hooks: { sendMail: (message) => mailer.sendMail(message) },
    }),
  )
  try {
    const handler = createAuthvoraHandler({ authvora: auth })
    const signup = await handler(
      new Request('http://127.0.0.1/v1/signup', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ email: 'ada@example.com', password: 'Password1', acceptedTermsAndPrivacy: true }),
      }),
    )
    if (signup.status !== 201) throw new Error('signup')
    const unknown = await handler(
      new Request('http://127.0.0.1/v1/login/email-otp/request', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ email: 'missing@example.com' }),
      }),
    )
    const known = await handler(
      new Request('http://127.0.0.1/v1/login/email-otp/request', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ email: 'ada@example.com' }),
      }),
    )
    if (unknown.status !== 200 || known.status !== 200) throw new Error('request')
    const hidden = await unknown.json()
    const sent = await known.json()
    if (hidden.message !== sent.message || mailer.messages.length !== 1) throw new Error('request')
    const code = mailer.messages[0].data.token
    if (!/^\d{6}$/.test(code)) throw new Error('code')
    const verified = await handler(
      new Request('http://127.0.0.1/v1/login/email-otp/verify', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ email: 'ada@example.com', code }),
      }),
    )
    if (verified.status !== 200) throw new Error('verify')
    const session = await verified.json()
    if (session.user.email !== 'ada@example.com' || !session.accessToken) throw new Error('verify')
  } finally {
    await auth.close()
  }
}

async function inviteMember() {
  const auth = createAuthvora(base({ features: ['tenancy'] }))
  try {
    const ada = await auth.users.signup({
      email: 'ada@example.com',
      password: 'Password1',
      acceptedTermsAndPrivacy: true,
      firstName: 'Ada',
    })
    if (!ada.tenantId || ada.role !== 'owner') throw new Error('personal')
    const invited = await auth.tenants.invite(ada.accessToken, ada.tenantId, { email: 'grace@example.com' })
    if (!invited.token || invited.token.length < 20) throw new Error('token')
    const grace = await auth.users.signup({
      email: 'grace@example.com',
      password: 'Password1',
      acceptedTermsAndPrivacy: true,
      inviteToken: invited.token,
    })
    if (grace.tenantId !== ada.tenantId || grace.role !== 'member') throw new Error('accept')
    const page = await auth.tenants.members(ada.accessToken, ada.tenantId)
    if (!page.members.some((member) => member.email === 'grace@example.com' && member.role === 'member')) throw new Error('member')
  } finally {
    await auth.close()
  }
}

const scenarios = [
  ['password-signup-login', passwordSignupLogin],
  ['verify-and-login', verifyAndLogin],
  ['request-reset', requestReset],
  ['login-methods', loginMethods],
  ['fake-google-login', fakeGoogleLogin],
  ['passkey-login', passkeyLogin],
  ['totp-enroll-and-verify', totpEnrollAndVerify],
  ['email-otp-login', emailOtpLogin],
  ['invite-member', inviteMember],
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
