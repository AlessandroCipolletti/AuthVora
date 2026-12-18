import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import path from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import { createAuthvoraHandler } from 'authvora/http'
import { readManifest } from 'authvora/manifest'
import { createPkce, mcpAuthorizeUrl } from 'authvora/mcp'
import { AuthvoraError, NOT_IMPLEMENTED, createAuthvora, type AuthvoraConfigInput } from 'authvora/server'
import { createTestContext } from 'authvora/testing'
import { AUTHVORA_TYPES_VERSION, toPayvoraAuthenticate } from 'authvora/types'
import { requireRecord } from './support.ts'

for (const key of Object.keys(process.env)) {
  if (/^AUTHVORA_(GOOGLE|FACEBOOK|GITHUB|APPLE|OAUTH|TOTP|WEBAUTHN|EMAIL_OTP|PUBLIC|LOG|MCP)_/.test(key)) delete process.env[key]
}

const packageRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')

test('public exports resolve', () => {
  assert.equal(typeof createAuthvora, 'function')
  assert.equal(typeof createAuthvoraHandler, 'function')
  assert.equal(typeof createPkce, 'function')
  assert.equal(typeof mcpAuthorizeUrl, 'function')
  assert.equal(createPkce().challenge.length, 43)
  assert.match(mcpAuthorizeUrl({
    issuer: 'http://127.0.0.1',
    clientId: 'avc_0123456789abcdef0123456789abcdef',
    redirectUri: 'http://127.0.0.1:7779/oauth/callback',
    codeChallenge: 'a'.repeat(43),
    state: 'state-state-state-state',
  }), /\/mcp\/oauth\/authorize\?/)
  assert.equal(typeof readManifest, 'function')
  assert.equal(typeof createTestContext, 'function')
  assert.equal(AUTHVORA_TYPES_VERSION, 1)
  assert.deepEqual(
    toPayvoraAuthenticate({ user: { isAdmin: false }, tenantId: 'tenant-1', role: 'owner', isFounder: false }),
    { accountId: 'tenant-1', isOwner: true, isAdmin: false },
  )
  assert.equal(NOT_IMPLEMENTED, 'NOT_IMPLEMENTED')
})

test('createAuthvora requires a database URL', () => {
  assert.throws(
    () => createAuthvora(undefined as unknown as AuthvoraConfigInput),
    (error: unknown) => error instanceof AuthvoraError && error.code === 'INVALID_CONFIG',
  )
})

test('handler requires an AuthVora instance', () => {
  assert.throws(
    () => createAuthvoraHandler(),
    (error: unknown) => error instanceof AuthvoraError && error.code === 'INVALID_CONFIG',
  )
})

test('manifest and the in-memory test context', async () => {
  const manifest = readManifest()
  assert.equal(manifest.version, 1)
  assert.ok(Array.isArray(manifest.features))
  const context = createTestContext()
  try {
    const session = await context.authvora.users.signup({
      email: 'ada@example.com',
      password: 'Password1',
      acceptedTermsAndPrivacy: true,
    })
    assert.equal(session.user.email, 'ada@example.com')
    const doctor = await context.authvora.doctor()
    assert.equal(requireRecord(doctor.config).mode, 'test')
    assert.equal(requireRecord(doctor.config).autoMigrate, true)
    assert.equal(requireRecord(doctor.config).databaseUrl, 'sqlite::memory:')
    assert.equal(typeof context.mailer.sendMail, 'function')
    assert.equal(context.mailer.messages.length, 0)
    assert.equal(typeof context.oauth.identify, 'function')
    assert.equal(typeof context.webauthn.register, 'function')
    assert.match(context.totpCode('GEZDGNBVGY3TQOJQ', new Date(0)), /^\d{6}$/)
    const handler = createAuthvoraHandler({ authvora: context.authvora, basePath: '/auth' })
    const prefixed = await handler(new Request('http://127.0.0.1/auth/v1/login-methods'))
    assert.equal(prefixed.status, 200)
    const glued = await handler(new Request('http://127.0.0.1/authv1/login-methods'))
    assert.equal(glued.status, 404)
  } finally {
    await context.authvora.close()
  }
})

test('cli help exits 0', () => {
  const result = spawnSync(process.execPath, ['bin/authvora.js', '--help'], {
    cwd: packageRoot,
    encoding: 'utf8',
  })
  assert.equal(result.status, 0)
  assert.match(result.stdout, /authvora/)
  assert.match(result.stdout, /Usage:/)
})

test('unknown cli command exits 1', () => {
  const result = spawnSync(process.execPath, ['bin/authvora.js', 'not-a-command'], {
    cwd: packageRoot,
    encoding: 'utf8',
  })
  assert.equal(result.status, 1)
  assert.match(result.stdout, /INVALID_INPUT/)
})
