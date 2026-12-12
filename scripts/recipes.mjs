import { createAuthvoraHandler } from 'authvora/http'
import { createAuthvora } from 'authvora/server'

const auth = createAuthvora({
  storage: { databaseUrl: 'sqlite::memory:' },
  autoMigrate: true,
  mode: 'test',
  featureEnv: null,
  loginMethods: ['password'],
  jwtSecret: 'recipe-jwt-secret-with-enough-entropy-01',
  bcryptCost: 4,
  authMode: 'bearer',
})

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
  console.log('password-signup-login ok')
} catch {
  console.error('password-signup-login failed')
  process.exitCode = 1
} finally {
  await auth.close()
}
