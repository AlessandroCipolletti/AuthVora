import assert from 'node:assert/strict'
import { generateKeyPairSync } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import test from 'node:test'
import { createPkce, mcpAuthorizeUrl, readAuthorizationRedirect } from 'authvora/mcp'
import { createAuthvoraHandler } from 'authvora/http'
import { AuthvoraError, createAuthvora, type AuthvoraConfigInput, type SignupInput } from 'authvora/server'
import { buildEdDsaSigner, hs256Signer, publicJwks, readToken, signToken, type TokenClaims } from '../dist/identity/jwt.js'
import { readMcpAccess, signMcpAccess } from '../dist/mcp/tokens.js'
import { defined, present, rejected } from './support.ts'

const SECRET = 'test-secret-test-secret-test-secret'
const STRONG = 'production-jwt-secret-with-entropy-01'
const PASSWORD = 'Password1'
const ISSUER = 'http://127.0.0.1'
const LOGIN = 'http://127.0.0.1/login'
const LOOPBACK = 'http://127.0.0.1:7779/oauth/callback'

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

function production(overrides: Partial<AuthvoraConfigInput> = {}) {
  return {
    storage: { databaseUrl: 'sqlite::memory:' },
    features: [],
    featureEnv: null,
    mode: 'production' as const,
    loginMethods: ['password'] as const,
    secondFactors: [] as const,
    jwtSecret: STRONG,
    autoMigrate: true,
    bcryptCost: 12,
    authMode: 'bearer' as const,
    oauth: {},
    ...overrides,
  }
}

function signupInput(email = 'ada@example.com'): SignupInput {
  return { email, password: PASSWORD, acceptedTermsAndPrivacy: true }
}

function ed25519Pem(): { privateKey: string; publicKey: string } {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519')
  return {
    privateKey: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
    publicKey: publicKey.export({ type: 'spki', format: 'pem' }).toString(),
  }
}

function headerOf(token: string): { alg?: string; kid?: string } {
  return JSON.parse(Buffer.from(present(token.split('.')[0]), 'base64url').toString('utf8')) as { alg?: string; kid?: string }
}

function claims(sub = 'user-1'): TokenClaims {
  const iat = Math.floor(Date.now() / 1000)
  return { sub, sid: 'session-1', use: 'access', iat, exp: iat + 60, jti: 'jti-1' }
}

test('eddsa signup refresh and a disabled user still fail verify', async () => {
  const keys = ed25519Pem()
  const dir = mkdtempSync(path.join(tmpdir(), 'authvora-eddsa-'))
  const databaseUrl = `sqlite:${path.join(dir, 'auth.sqlite')}`
  const auth = open({
    storage: { databaseUrl },
    jwtSecret: '',
    jwtAlg: 'EdDSA',
    jwtPrivateKey: keys.privateKey,
  })
  try {
    const session = await auth.users.signup(signupInput())
    assert.equal(headerOf(session.accessToken).alg, 'EdDSA')
    assert.equal(typeof headerOf(session.accessToken).kid, 'string')
    const refreshed = await auth.sessions.refresh(session.refreshToken)
    assert.equal(headerOf(refreshed.accessToken).alg, 'EdDSA')
    assert.equal(headerOf(refreshed.refreshToken).kid, headerOf(session.accessToken).kid)
    const db = new DatabaseSync(databaseUrl.slice('sqlite:'.length))
    try {
      db.prepare('UPDATE authvora_users SET disabled = 1').run()
    } finally {
      db.close()
    }
    const denied = await rejected(auth.sessions.verifyAccess(refreshed.accessToken))
    assert.equal(denied.code, 'ACCOUNT_DISABLED')
  } finally {
    await auth.close()
    rmSync(dir, { recursive: true, force: true })
  }
})

test('eddsa signs and reads an mcp access token', async () => {
  const keys = ed25519Pem()
  const built = buildEdDsaSigner({ privateKeyPem: keys.privateKey, keyId: undefined, previousPems: [] })
  const iat = Math.floor(Date.now() / 1000)
  const token = signMcpAccess({ sub: 'user-1', cid: 'client-1', scope: 'docs:read', iat, jti: 'jti-mcp' }, built.signer)
  assert.equal(headerOf(token).alg, 'EdDSA')
  const read = readMcpAccess(token, built.signer, new Date())
  assert.equal(defined(read).sub, 'user-1')
  assert.equal(defined(read).cid, 'client-1')
  assert.equal(defined(read).scope, 'docs:read')
  const auth = open({
    jwtSecret: '',
    jwtAlg: 'EdDSA',
    jwtPrivateKey: keys.privateKey,
    features: ['mcp-oauth'],
    mcp: { scopes: 'docs:read', publicBaseUrl: ISSUER, loginUrl: LOGIN, redirectOrigins: [] },
  })
  try {
    const handler = createAuthvoraHandler({ authvora: auth })
    const registered = await handler(new Request(`${ISSUER}/mcp/oauth/register`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        client_name: 'Example CLI',
        redirect_uris: [LOOPBACK],
        token_endpoint_auth_method: 'none',
        grant_types: ['authorization_code', 'refresh_token'],
        response_types: ['code'],
      }),
    }))
    const client = await registered.json()
    const pkce = createPkce()
    const authorize = mcpAuthorizeUrl({
      issuer: ISSUER,
      clientId: client.client_id,
      redirectUri: client.redirect_uris[0],
      codeChallenge: pkce.challenge,
      state: 'state-state-state-state',
      scope: 'docs:read',
    })
    const anonymous = await handler(new Request(authorize))
    const login = new URL(present(anonymous.headers.get('location')))
    const returnUrl = present(login.searchParams.get('returnUrl'))
    const session = await auth.users.signup(signupInput('mcp@example.com'))
    const continued = await handler(new Request(returnUrl, { headers: { authorization: `Bearer ${session.accessToken}` } }))
    const redirected = readAuthorizationRedirect(present(continued.headers.get('location')))
    const tokenResponse = await handler(new Request(`${ISSUER}/mcp/oauth/token`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        client_id: client.client_id,
        redirect_uri: client.redirect_uris[0],
        code: present(redirected.code),
        code_verifier: pkce.verifier,
      }).toString(),
    }))
    const issued = await tokenResponse.json()
    assert.equal(tokenResponse.status, 200)
    assert.equal(headerOf(issued.access_token).alg, 'EdDSA')
    const verified = await auth.mcp.verifyAccess(issued.access_token)
    assert.equal(defined(verified).userId, session.user.id)
    assert.equal(await rejected(auth.sessions.verifyAccess(issued.access_token)).then((error) => error.code), 'SESSION_EXPIRED')
  } finally {
    await auth.close()
  }
})

test('wrong algorithm, wrong kid, and a tampered payload fail signature', () => {
  const first = ed25519Pem()
  const second = ed25519Pem()
  const current = buildEdDsaSigner({ privateKeyPem: first.privateKey, keyId: undefined, previousPems: [] })
  const other = buildEdDsaSigner({ privateKeyPem: second.privateKey, keyId: undefined, previousPems: [] })
  const token = signToken(claims(), current.signer)
  const hs = readToken(token, hs256Signer(SECRET), new Date())
  assert.equal(hs.ok, false)
  if (!hs.ok) assert.equal(hs.reason, 'signature')
  const wrongKey = readToken(token, other.signer, new Date())
  assert.equal(wrongKey.ok, false)
  if (!wrongKey.ok) assert.equal(wrongKey.reason, 'signature')
  const [header, payload, signature] = token.split('.')
  const tampered = readToken(`${header}.${present(payload).slice(0, -1)}${present(payload).endsWith('a') ? 'b' : 'a'}.${signature}`, current.signer, new Date())
  assert.equal(tampered.ok, false)
  if (!tampered.ok) assert.equal(tampered.reason, 'signature')
  const none = readToken(`${Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT' })).toString('base64url')}.${payload}.`, current.signer, new Date())
  assert.equal(none.ok, false)
})

test('an explicit previous kid verifies a token signed with that id', () => {
  const previous = ed25519Pem()
  const current = ed25519Pem()
  const oldSigner = buildEdDsaSigner({ privateKeyPem: previous.privateKey, keyId: 'key-2024', previousPems: [] })
  const oldToken = signToken(claims(), oldSigner.signer)
  assert.equal(headerOf(oldToken).kid, 'key-2024')
  const rotated = buildEdDsaSigner({
    privateKeyPem: current.privateKey,
    keyId: 'key-2025',
    previousPems: [`kid:key-2024:${previous.publicKey}`],
  })
  const read = readToken(oldToken, rotated.signer, new Date())
  assert.equal(read.ok, true)
  const withoutPrefix = buildEdDsaSigner({
    privateKeyPem: current.privateKey,
    keyId: 'key-2025',
    previousPems: [previous.publicKey],
  })
  const missed = readToken(oldToken, withoutPrefix.signer, new Date())
  assert.equal(missed.ok, false)
  assert.equal(headerOf(signToken(claims('user-2'), rotated.signer)).kid, 'key-2025')
})

test('a previous public key verifies an old token and new tokens use the current kid', () => {
  const previous = ed25519Pem()
  const current = ed25519Pem()
  const oldSigner = buildEdDsaSigner({ privateKeyPem: previous.privateKey, keyId: undefined, previousPems: [] })
  const oldToken = signToken(claims(), oldSigner.signer)
  const rotated = buildEdDsaSigner({
    privateKeyPem: current.privateKey,
    keyId: undefined,
    previousPems: [previous.publicKey],
  })
  const read = readToken(oldToken, rotated.signer, new Date())
  assert.equal(read.ok, true)
  const fresh = signToken(claims('user-2'), rotated.signer)
  assert.equal(headerOf(fresh).kid, publicJwks(rotated.signer).keys[0]?.kid)
  assert.notEqual(headerOf(fresh).kid, headerOf(oldToken).kid)
  assert.equal(headerOf(oldToken).kid, publicJwks(rotated.signer).keys[1]?.kid)
})

test('jwks is empty for hs256 and public for eddsa', async () => {
  const hmac = open()
  try {
    const handler = createAuthvoraHandler({ authvora: hmac })
    const response = await handler(new Request('http://127.0.0.1/v1/jwks'))
    const body = await response.json()
    assert.equal(response.status, 200)
    assert.deepEqual(body, { keys: [] })
    assert.equal(JSON.stringify(body).includes(SECRET), false)
    const posted = await handler(new Request('http://127.0.0.1/v1/jwks', { method: 'POST' }))
    assert.equal(posted.status, 405)
  } finally {
    await hmac.close()
  }

  const keys = ed25519Pem()
  const eddsa = open({ jwtSecret: '', jwtAlg: 'EdDSA', jwtPrivateKey: keys.privateKey, jwtPreviousPublicKeys: [] })
  try {
    const body = eddsa.jwks()
    assert.equal(body.keys.length, 1)
    assert.equal(body.keys[0]?.kty, 'OKP')
    assert.equal(body.keys[0]?.crv, 'Ed25519')
    assert.equal(typeof body.keys[0]?.x, 'string')
    assert.equal(JSON.stringify(body).includes('BEGIN'), false)
    assert.equal('d' in defined(body.keys[0]), false)
    const report = JSON.stringify(eddsa.redactedConfig())
    assert.equal(report.includes('BEGIN'), false)
    assert.equal(report.includes(SECRET), false)
    assert.match(report, /"jwtAlg":"EdDSA"/)
  } finally {
    await eddsa.close()
  }
})

test('production doctor rejects a missing or non-ed25519 private key without echoing it', async () => {
  const missing = createAuthvora(production({ jwtSecret: '', jwtAlg: 'EdDSA' }))
  try {
    const report = await missing.doctor()
    const check = report.checks.find((item) => item.id === 'jwt-key')
    assert.equal(defined(check).ok, false)
    assert.equal(defined(check).code, 'JWT_KEY_MISSING')
    assert.equal(JSON.stringify(report).includes('BEGIN'), false)
  } finally {
    await missing.close()
  }
  const pem = '-----BEGIN PRIVATE KEY-----\nnot-a-real-ed25519-key\n-----END PRIVATE KEY-----'
  const invalid = createAuthvora(production({ jwtSecret: '', jwtAlg: 'EdDSA', jwtPrivateKey: pem }))
  try {
    const report = await invalid.doctor()
    const check = report.checks.find((item) => item.id === 'jwt-key')
    assert.equal(defined(check).ok, false)
    assert.equal(defined(check).code, 'JWT_KEY_INVALID')
    assert.equal(JSON.stringify(report).includes('not-a-real-ed25519-key'), false)
    assert.equal(JSON.stringify(report).includes('BEGIN PRIVATE KEY'), false)
  } finally {
    await invalid.close()
  }
})

test('startup rejects a private key with hs256 and an hmac secret with eddsa', () => {
  const keys = ed25519Pem()
  assert.throws(
    () => open({ jwtPrivateKey: keys.privateKey }),
    (error: unknown) => error instanceof AuthvoraError && error.code === 'INVALID_CONFIG',
  )
  assert.throws(
    () => open({ jwtAlg: 'EdDSA', jwtPrivateKey: keys.privateKey }),
    (error: unknown) => error instanceof AuthvoraError && error.code === 'INVALID_CONFIG' && /AUTHVORA_JWT_SECRET/.test((error as AuthvoraError).message),
  )
})
