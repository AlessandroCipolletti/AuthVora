import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import test from 'node:test'
import { createPkce, mcpAuthorizeUrl, readAuthorizationRedirect } from 'authvora/mcp'
import { createAuthvoraHandler } from 'authvora/http'
import { AUTHVORA_VERSION, createAuthvora, type AuthvoraConfigInput, type AuthvoraEvent, type SignupInput } from 'authvora/server'
import { createFakeMailer } from 'authvora/testing'
import { present, defined } from './support.ts'

for (const key of Object.keys(process.env)) {
  if (/^AUTHVORA_(GOOGLE|FACEBOOK|GITHUB|APPLE|OAUTH|TOTP|WEBAUTHN|EMAIL_OTP|PUBLIC|LOG|MCP)_/.test(key)) delete process.env[key]
}

const SECRET = 'test-secret-test-secret-test-secret'
const PASSWORD = 'Password1'
const ISSUER = 'http://127.0.0.1'
const LOGIN = 'http://127.0.0.1/login'
const LOOPBACK = 'http://127.0.0.1:7779/oauth/callback'
const STATE = 'state-state-state-state'

function open(overrides: Partial<AuthvoraConfigInput> = {}) {
  return createAuthvora({
    storage: { databaseUrl: 'sqlite::memory:' },
    features: ['mcp-oauth'],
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
    mcp: {
      scopes: 'docs:read docs:write',
      publicBaseUrl: ISSUER,
      loginUrl: LOGIN,
      redirectOrigins: ['https://gates.example'],
    },
    ...overrides,
  } as AuthvoraConfigInput)
}

function signupBody(email = 'ada@example.com'): SignupInput {
  return { email, password: PASSWORD, acceptedTermsAndPrivacy: true }
}

async function codeOf(promise: Promise<unknown>): Promise<string> {
  try {
    await promise
    return ''
  } catch (error) {
    return error && typeof error === 'object' && 'code' in error ? String(error.code) : ''
  }
}

function claims(token: string) {
  return JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString('utf8'))
}

test('mcp routes stay disabled until the feature is on', async () => {
  const auth = open({ features: [], mcp: {} })
  try {
    const handler = createAuthvoraHandler({ authvora: auth })
    const discovery = await handler(new Request(`${ISSUER}/.well-known/oauth-authorization-server`))
    const body = await discovery.json()
    assert.equal(discovery.status, 404)
    assert.equal(body.code, 'FEATURE_DISABLED')
    assert.equal(await codeOf(auth.mcp.register({ redirect_uris: [LOOPBACK] })), 'FEATURE_DISABLED')
  } finally {
    await auth.close()
  }
})

test('public client login return, code, rotation, revoke, and hashed storage', async () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'authvora-mcp-'))
  const databaseUrl = `sqlite:${path.join(dir, 'auth.sqlite')}`
  const events: AuthvoraEvent[] = []
  const auth = open({
    storage: { databaseUrl },
    features: ['mcp-oauth', 'account-lifecycle'],
    hooks: { onEvent: (event) => {
        events.push(event)
      } },
  })
  try {
    const handler = createAuthvoraHandler({ authvora: auth })
    const registered = await handler(
      new Request(`${ISSUER}/mcp/oauth/register`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          client_name: 'Example CLI',
          redirect_uris: [LOOPBACK],
          token_endpoint_auth_method: 'none',
          grant_types: ['authorization_code', 'refresh_token'],
          response_types: ['code'],
        }),
      }),
    )
    const client = await registered.json()
    assert.equal(registered.status, 201)
    assert.match(client.client_id, /^avc_[0-9a-f]{32}$/)
    assert.equal(client.client_secret, undefined)
    assert.equal(client.token_endpoint_auth_method, 'none')
    assert.equal(client.scope, 'docs:read docs:write')
    assert.equal(events.some((event) => event.event === 'mcp.client_registered' && event.clientId === client.client_id), true)

    const pkce = createPkce()
    const authorize = mcpAuthorizeUrl({
      issuer: ISSUER,
      clientId: client.client_id,
      redirectUri: client.redirect_uris[0],
      codeChallenge: pkce.challenge,
      state: STATE,
      scope: 'docs:read',
    })
    const anonymous = await handler(new Request(`${authorize}&returnUrl=${encodeURIComponent('https://evil.example/phish')}`))
    assert.equal(anonymous.status, 302)
    const login = new URL(present(anonymous.headers.get('location')))
    assert.equal(login.origin + login.pathname, LOGIN)
    const returnUrl = new URL(present(login.searchParams.get('returnUrl')))
    assert.equal(returnUrl.origin, ISSUER)
    assert.equal(returnUrl.pathname, '/mcp/oauth/continue')
    assert.match(returnUrl.searchParams.get('sessionId') ?? '', /^[0-9a-f-]{36}$/i)
    assert.equal(present(anonymous.headers.get('location')).includes('evil.example'), false)

    const signup = await handler(
      new Request(`${ISSUER}/v1/signup`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(signupBody()),
      }),
    )
    const session = await signup.json()
    assert.equal(signup.status, 201)
    const continued = await handler(
      new Request(returnUrl, { headers: { authorization: `Bearer ${session.accessToken}` } }),
    )
    assert.equal(continued.status, 302)
    const redirected = readAuthorizationRedirect(present(continued.headers.get('location')))
    assert.equal(redirected.state, STATE)
    assert.ok(redirected.code)
    assert.equal(new URL(present(continued.headers.get('location'))).origin, 'http://127.0.0.1:7779')

    const wrong = await handler(
      new Request(`${ISSUER}/mcp/oauth/token`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          grant_type: 'authorization_code',
          client_id: client.client_id,
          redirect_uri: client.redirect_uris[0],
          code: redirected.code,
          code_verifier: 'a'.repeat(43),
        }),
      }),
    )
    assert.equal(wrong.status, 400)
    assert.equal((await wrong.json()).code, 'MCP_PKCE_INVALID')

    const tokenResponse = await handler(
      new Request(`${ISSUER}/mcp/oauth/token`, {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'authorization_code',
          client_id: client.client_id,
          redirect_uri: client.redirect_uris[0],
          code: redirected.code,
          code_verifier: pkce.verifier,
        }).toString(),
      }),
    )
    const token = await tokenResponse.json()
    assert.equal(tokenResponse.status, 200)
    assert.equal(token.token_type, 'Bearer')
    assert.equal(token.expires_in, 900)
    assert.equal(token.scope, 'docs:read')
    assert.match(token.refresh_token, /^avr_[0-9a-f]{64}$/)
    const accessClaims = claims(token.access_token)
    assert.equal(accessClaims.typ, 'authvora_mcp_access')
    assert.equal(accessClaims.sub, session.user.id)
    assert.equal(accessClaims.cid, client.client_id)
    assert.equal(await codeOf(auth.sessions.verifyAccess(token.access_token)), 'SESSION_EXPIRED')
    const verified = await auth.mcp.verifyAccess(token.access_token)
    assert.equal(defined(verified).userId, session.user.id)
    assert.deepEqual(defined(verified).scopes, ['docs:read'])

    const replay = await handler(
      new Request(`${ISSUER}/mcp/oauth/token`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          grant_type: 'authorization_code',
          client_id: client.client_id,
          redirect_uri: client.redirect_uris[0],
          code: redirected.code,
          code_verifier: pkce.verifier,
        }),
      }),
    )
    assert.equal((await replay.json()).code, 'MCP_GRANT_INVALID')

    const rotated = await auth.mcp.token({
      grant_type: 'refresh_token',
      client_id: client.client_id,
      refresh_token: token.refresh_token,
    })
    assert.notEqual(rotated.refresh_token, token.refresh_token)
    assert.equal(rotated.scope, 'docs:read')
    assert.equal(await codeOf(auth.mcp.token({
      grant_type: 'refresh_token',
      client_id: client.client_id,
      refresh_token: token.refresh_token,
    })), 'MCP_GRANT_REUSED')
    assert.equal(await codeOf(auth.mcp.token({
      grant_type: 'refresh_token',
      client_id: client.client_id,
      refresh_token: rotated.refresh_token,
    })), 'MCP_GRANT_INVALID')

    const second = createPkce()
    const again = await handler(
      new Request(mcpAuthorizeUrl({
        issuer: ISSUER,
        clientId: client.client_id,
        redirectUri: client.redirect_uris[0],
        codeChallenge: second.challenge,
        state: STATE,
        scope: 'docs:read docs:write',
      }), { headers: { authorization: `Bearer ${session.accessToken}` } }),
    )
    const secondCode = readAuthorizationRedirect(present(again.headers.get('location')))
    const secondToken = await auth.mcp.token({
      grant_type: 'authorization_code',
      client_id: client.client_id,
      redirect_uri: client.redirect_uris[0],
      code: secondCode.code,
      code_verifier: second.verifier,
    })
    const revoked = await handler(
      new Request(`${ISSUER}/mcp/oauth/revoke`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ token: secondToken.refresh_token, client_id: client.client_id }),
      }),
    )
    assert.equal(revoked.status, 200)
    assert.deepEqual(await revoked.json(), {})
    const unknown = await auth.mcp.revoke({ token: 'avr_' + 'ab'.repeat(32), client_id: client.client_id })
    assert.deepEqual(unknown, {})
    assert.equal(await codeOf(auth.mcp.token({
      grant_type: 'refresh_token',
      client_id: client.client_id,
      refresh_token: secondToken.refresh_token,
    })), 'MCP_GRANT_INVALID')

    const names = events.map((event) => event.event)
    assert.ok(names.includes('mcp.client_registered'))
    assert.ok(names.includes('mcp.token_issued'))
    assert.ok(names.includes('mcp.token_revoked'))
    const encoded = JSON.stringify(events)
    assert.equal(encoded.includes(token.refresh_token), false)
    assert.equal(encoded.includes(redirected.code), false)
    assert.equal(encoded.includes(SECRET), false)

    await auth.users.disable(session.user.id)
    assert.equal(await codeOf(auth.mcp.verifyAccess(secondToken.access_token)), 'ACCOUNT_DISABLED')
  } finally {
    await auth.close()
  }

  const db = new DatabaseSync(databaseUrl.slice('sqlite:'.length))
  try {
    const dump = JSON.stringify(db.prepare('SELECT * FROM authvora_mcp_refresh_tokens').all())
      + JSON.stringify(db.prepare('SELECT authorization_code_hash FROM authvora_mcp_authorization_sessions').all())
    assert.equal(dump.includes('avr_'), false)
    assert.equal(dump.includes('avm_'), false)
    assert.match(dump, /[a-f0-9]{64}/)
  } finally {
    db.close()
    rmSync(dir, { recursive: true, force: true })
  }
})

test('continue hook redirect, allowlist, scopes, and confidential clients', async () => {
  let calls = 0
  let sessionId = ''
  const auth = open({
    hooks: {
      beforeMcpAuthorizeContinue(input) {
        sessionId = input.authorizationSessionId
        calls += 1
        if (calls === 1) return { redirect: 'https://gates.example/hold' }
        return undefined
      },
      mcpScopes(input) {
        return input.requested.filter((scope) => scope === 'docs:read')
      },
    },
  })
  try {
    const handler = createAuthvoraHandler({ authvora: auth })
    const discovery = await handler(new Request(`${ISSUER}/.well-known/oauth-authorization-server`))
    const metadata = await discovery.json()
    assert.equal(discovery.status, 200)
    assert.equal(metadata.issuer, ISSUER)
    assert.equal(metadata.authorization_endpoint, `${ISSUER}/mcp/oauth/authorize`)
    assert.equal(metadata.token_endpoint, `${ISSUER}/mcp/oauth/token`)
    assert.equal(metadata.registration_endpoint, `${ISSUER}/mcp/oauth/register`)
    assert.equal(metadata.revocation_endpoint, `${ISSUER}/mcp/oauth/revoke`)
    assert.deepEqual(metadata.code_challenge_methods_supported, ['S256'])
    assert.deepEqual(metadata.scopes_supported, ['docs:read', 'docs:write'])
    assert.equal(metadata.authvora_version, AUTHVORA_VERSION)

    const blocked = await handler(
      new Request(`${ISSUER}/mcp/oauth/register`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ redirect_uris: ['https://evil.example/callback'] }),
      }),
    )
    assert.equal((await blocked.json()).code, 'OPEN_REDIRECT')
    const plainHttp = await handler(
      new Request(`${ISSUER}/mcp/oauth/register`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ redirect_uris: ['http://evil.example/callback'] }),
      }),
    )
    assert.equal((await plainHttp.json()).code, 'OPEN_REDIRECT')
    assert.equal(await codeOf(auth.mcp.register({ redirect_uris: [LOOPBACK], scope: 'docs:read notes:read' })), 'INVALID_INPUT')

    const client = await auth.mcp.register({
      redirect_uris: [LOOPBACK],
      token_endpoint_auth_method: 'client_secret_post',
    })
    assert.match(present(client.client_secret), /^avs_[0-9a-f]{64}$/)
    const signup = await auth.users.signup(signupBody())
    const pkce = createPkce()
    const held = await handler(
      new Request(mcpAuthorizeUrl({
        issuer: ISSUER,
        clientId: client.client_id,
        redirectUri: LOOPBACK,
        codeChallenge: pkce.challenge,
        state: STATE,
      }), { headers: { authorization: `Bearer ${signup.accessToken}` } }),
    )
    assert.equal(held.status, 302)
    assert.equal(held.headers.get('location'), 'https://gates.example/hold')
    assert.equal(readAuthorizationRedirect(present(held.headers.get('location'))).code, null)

    const plain = new URL(mcpAuthorizeUrl({
      issuer: ISSUER,
      clientId: client.client_id,
      redirectUri: LOOPBACK,
      codeChallenge: pkce.challenge,
      state: STATE,
    }))
    plain.searchParams.set('code_challenge_method', 'plain')
    const plainMethod = await handler(new Request(plain, { headers: { authorization: `Bearer ${signup.accessToken}` } }))
    assert.equal((await plainMethod.json()).code, 'MCP_PKCE_INVALID')

    const released = await handler(
      new Request(`${ISSUER}/mcp/oauth/continue?sessionId=${sessionId}`, {
        headers: { authorization: `Bearer ${signup.accessToken}` },
      }),
    )
    assert.equal(released.status, 302)
    const redirected = readAuthorizationRedirect(present(released.headers.get('location')))
    assert.ok(redirected.code)
    assert.equal(await codeOf(auth.mcp.token({
      grant_type: 'authorization_code',
      client_id: client.client_id,
      redirect_uri: LOOPBACK,
      code: redirected.code,
      code_verifier: pkce.verifier,
    })), 'MCP_CLIENT_INVALID')
    const token = await auth.mcp.token({
      grant_type: 'authorization_code',
      client_id: client.client_id,
      client_secret: client.client_secret,
      redirect_uri: LOOPBACK,
      code: redirected.code,
      code_verifier: pkce.verifier,
    })
    assert.equal(token.scope, 'docs:read')
    assert.equal(token.scope.includes('docs:write'), false)
  } finally {
    await auth.close()
  }

  const evil = open({
    hooks: {
      beforeMcpAuthorizeContinue() {
        return { redirect: 'https://evil.example/phish' }
      },
    },
  })
  try {
    const client = await evil.mcp.register({ redirect_uris: [LOOPBACK] })
    const signup = await evil.users.signup(signupBody('bea@example.com'))
    const pkce = createPkce()
    assert.equal(await codeOf(evil.mcp.authorize({
      issuer: ISSUER,
      accessToken: signup.accessToken,
      query: {
        response_type: 'code',
        client_id: client.client_id,
        redirect_uri: LOOPBACK,
        code_challenge: pkce.challenge,
        code_challenge_method: 'S256',
        state: STATE,
      },
    })), 'OPEN_REDIRECT')
  } finally {
    await evil.close()
  }
})

test('cookie registration does not require the csrf header and login url is required', async () => {
  const cookies = open({ authMode: 'cookie' })
  try {
    const handler = createAuthvoraHandler({ authvora: cookies })
    const registered = await handler(
      new Request(`${ISSUER}/mcp/oauth/register`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ redirect_uris: [LOOPBACK] }),
      }),
    )
    assert.equal(registered.status, 201)
  } finally {
    await cookies.close()
  }

  const bare = open({
    mcp: { scopes: 'docs:read', publicBaseUrl: ISSUER, redirectOrigins: [] },
  })
  try {
    const client = await bare.mcp.register({ redirect_uris: [LOOPBACK], scope: 'docs:read' })
    const pkce = createPkce()
    assert.equal(await codeOf(bare.mcp.authorize({
      issuer: ISSUER,
      query: {
        response_type: 'code',
        client_id: client.client_id,
        redirect_uri: LOOPBACK,
        code_challenge: pkce.challenge,
        code_challenge_method: 'S256',
        state: STATE,
      },
    })), 'INVALID_CONFIG')
  } finally {
    await bare.close()
  }
})

test('continue hook sees the email lockout signal', async () => {
  let now = Date.parse('2026-06-01T12:00:00.000Z')
  let lockout = null
  const mailer = createFakeMailer()
  const auth = open({
    features: ['mcp-oauth', 'email-verification'],
    now: () => new Date(now),
    emailVerification: { graceHours: 1 },
    hooks: {
      sendMail: (message) => mailer.sendMail(message),
      beforeMcpAuthorizeContinue(input) {
        lockout = input.emailVerificationLockout
        return { redirect: 'https://gates.example/hold' }
      },
    },
  })
  try {
    const client = await auth.mcp.register({ redirect_uris: [LOOPBACK] })
    const signup = await auth.users.signup(signupBody())
    const pkce = createPkce()
    const query = {
      response_type: 'code',
      client_id: client.client_id,
      redirect_uri: LOOPBACK,
      code_challenge: pkce.challenge,
      code_challenge_method: 'S256',
      state: STATE,
    }
    const inside = await auth.mcp.authorize({ issuer: ISSUER, accessToken: signup.accessToken, query })
    assert.equal(inside.location, 'https://gates.example/hold')
    assert.equal(lockout, false)
    now += 2 * 60 * 60 * 1000
    const refreshed = await auth.sessions.refresh(signup.refreshToken)
    await auth.mcp.authorize({
      issuer: ISSUER,
      accessToken: refreshed.accessToken,
      query: { ...query, code_challenge: createPkce().challenge },
    })
    assert.equal(lockout, true)
  } finally {
    await auth.close()
  }
})

test('login return issuer, form registration, and disabled grants are not burned', async () => {
  const foreign = open({
    mcp: {
      scopes: 'docs:read',
      loginUrl: LOGIN,
      redirectOrigins: ['https://gates.example'],
    },
  })
  try {
    const client = await foreign.mcp.register({ redirect_uris: [LOOPBACK] })
    const pkce = createPkce()
    const query = {
      response_type: 'code',
      client_id: client.client_id,
      redirect_uri: LOOPBACK,
      code_challenge: pkce.challenge,
      code_challenge_method: 'S256',
      state: STATE,
    }
    assert.equal(await codeOf(foreign.mcp.authorize({ issuer: 'https://evil.example', query })), 'OPEN_REDIRECT')
    const loopback = await foreign.mcp.authorize({ issuer: ISSUER, query })
    const login = new URL(loopback.location)
    assert.equal(`${login.origin}${login.pathname}`, LOGIN)
    const signup = await foreign.users.signup(signupBody('cio@example.com'))
    assert.equal(await codeOf(foreign.mcp.authorize({
      issuer: 'https://evil.example',
      accessToken: signup.accessToken,
      query,
    })), 'OPEN_REDIRECT')
  } finally {
    await foreign.close()
  }

  const auth = open({ features: ['mcp-oauth', 'account-lifecycle'] })
  try {
    const handler = createAuthvoraHandler({ authvora: auth })
    const registered = await handler(
      new Request(`${ISSUER}/mcp/oauth/register`, {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          redirect_uris: LOOPBACK,
          grant_types: 'authorization_code refresh_token',
          response_types: 'code',
          client_name: 'Form CLI',
        }).toString(),
      }),
    )
    const client = await registered.json()
    assert.equal(registered.status, 201)
    assert.equal(client.client_name, 'Form CLI')
    assert.deepEqual(client.redirect_uris, [LOOPBACK])
    const signup = await auth.users.signup(signupBody('dee@example.com'))
    const pkce = createPkce()
    const started = await auth.mcp.authorize({
      issuer: ISSUER,
      accessToken: signup.accessToken,
      query: {
        response_type: 'code',
        client_id: client.client_id,
        redirect_uri: LOOPBACK,
        code_challenge: pkce.challenge,
        code_challenge_method: 'S256',
        state: STATE,
      },
    })
    const code = readAuthorizationRedirect(started.location).code
    await auth.users.disable(signup.user.id)
    const exchange = {
      grant_type: 'authorization_code',
      client_id: client.client_id,
      redirect_uri: LOOPBACK,
      code,
      code_verifier: pkce.verifier,
    }
    assert.equal(await codeOf(auth.mcp.token(exchange)), 'ACCOUNT_DISABLED')
    assert.equal(await codeOf(auth.mcp.token(exchange)), 'ACCOUNT_DISABLED')
  } finally {
    await auth.close()
  }
})

test('a rotated refresh token revokes the family after its own expiry', async () => {
  let now = Date.parse('2026-06-01T00:00:00.000Z')
  const auth = open({ now: () => new Date(now) })
  try {
    const client = await auth.mcp.register({ redirect_uris: [LOOPBACK] })
    const signup = await auth.users.signup(signupBody('eve@example.com'))
    const pkce = createPkce()
    const started = await auth.mcp.authorize({
      issuer: ISSUER,
      accessToken: signup.accessToken,
      query: {
        response_type: 'code',
        client_id: client.client_id,
        redirect_uri: LOOPBACK,
        code_challenge: pkce.challenge,
        code_challenge_method: 'S256',
        state: STATE,
        scope: 'docs:read',
      },
    })
    const code = readAuthorizationRedirect(started.location).code
    const token = await auth.mcp.token({
      grant_type: 'authorization_code',
      client_id: client.client_id,
      redirect_uri: LOOPBACK,
      code,
      code_verifier: pkce.verifier,
    })
    now += 29 * 24 * 60 * 60 * 1000
    const rotated = await auth.mcp.token({
      grant_type: 'refresh_token',
      client_id: client.client_id,
      refresh_token: token.refresh_token,
    })
    now += 3 * 24 * 60 * 60 * 1000
    assert.equal(await codeOf(auth.mcp.token({
      grant_type: 'refresh_token',
      client_id: client.client_id,
      refresh_token: token.refresh_token,
    })), 'MCP_GRANT_REUSED')
    assert.equal(await codeOf(auth.mcp.token({
      grant_type: 'refresh_token',
      client_id: client.client_id,
      refresh_token: rotated.refresh_token,
    })), 'MCP_GRANT_INVALID')
    assert.equal(await codeOf(auth.mcp.token({
      grant_type: 'refresh_token',
      client_id: client.client_id,
      refresh_token: token.refresh_token,
    })), 'MCP_GRANT_INVALID')
  } finally {
    await auth.close()
  }
})

test('hard delete cascades mcp grants', async () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'authvora-mcp-delete-'))
  const databaseUrl = `sqlite:${path.join(dir, 'auth.sqlite')}`
  const auth = open({
    storage: { databaseUrl },
    features: ['mcp-oauth', 'account-lifecycle'],
  })
  try {
    const client = await auth.mcp.register({ redirect_uris: [LOOPBACK] })
    const signup = await auth.users.signup(signupBody('fay@example.com'))
    const pkce = createPkce()
    const started = await auth.mcp.authorize({
      issuer: ISSUER,
      accessToken: signup.accessToken,
      query: {
        response_type: 'code',
        client_id: client.client_id,
        redirect_uri: LOOPBACK,
        code_challenge: pkce.challenge,
        code_challenge_method: 'S256',
        state: STATE,
      },
    })
    const code = readAuthorizationRedirect(started.location).code
    await auth.mcp.token({
      grant_type: 'authorization_code',
      client_id: client.client_id,
      redirect_uri: LOOPBACK,
      code,
      code_verifier: pkce.verifier,
    })
    await auth.users.hardDelete(signup.user.id)
  } finally {
    await auth.close()
  }
  const db = new DatabaseSync(databaseUrl.slice('sqlite:'.length))
  try {
    const sessions = db.prepare('SELECT id FROM authvora_mcp_authorization_sessions').all()
    const refreshes = db.prepare('SELECT id FROM authvora_mcp_refresh_tokens').all()
    assert.equal(sessions.length, 0)
    assert.equal(refreshes.length, 0)
  } finally {
    db.close()
    rmSync(dir, { recursive: true, force: true })
  }
})

test('disabled refresh is refused without rotation', async () => {
  const auth = open({ features: ['mcp-oauth', 'account-lifecycle'] })
  try {
    const client = await auth.mcp.register({ redirect_uris: [LOOPBACK] })
    const signup = await auth.users.signup(signupBody('gus@example.com'))
    const pkce = createPkce()
    const started = await auth.mcp.authorize({
      issuer: ISSUER,
      accessToken: signup.accessToken,
      query: {
        response_type: 'code',
        client_id: client.client_id,
        redirect_uri: LOOPBACK,
        code_challenge: pkce.challenge,
        code_challenge_method: 'S256',
        state: STATE,
      },
    })
    const code = readAuthorizationRedirect(started.location).code
    const token = await auth.mcp.token({
      grant_type: 'authorization_code',
      client_id: client.client_id,
      redirect_uri: LOOPBACK,
      code,
      code_verifier: pkce.verifier,
    })
    await auth.users.disable(signup.user.id)
    const refresh = {
      grant_type: 'refresh_token',
      client_id: client.client_id,
      refresh_token: token.refresh_token,
    }
    assert.equal(await codeOf(auth.mcp.token(refresh)), 'ACCOUNT_DISABLED')
    assert.equal(await codeOf(auth.mcp.token(refresh)), 'ACCOUNT_DISABLED')
  } finally {
    await auth.close()
  }
})
