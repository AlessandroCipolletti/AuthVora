import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import path from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import { createAuthvoraHandler } from 'authvora/http'
import { readManifest } from 'authvora/manifest'
import { createMcpServer } from 'authvora/mcp'
import { NOT_IMPLEMENTED, createAuthvora } from 'authvora/server'
import { createTestContext } from 'authvora/testing'
import { AUTHVORA_TYPES_VERSION } from 'authvora/types'

for (const key of Object.keys(process.env)) {
  if (/^AUTHVORA_(GOOGLE|FACEBOOK|GITHUB|APPLE|OAUTH|TOTP|WEBAUTHN|EMAIL_OTP|PUBLIC|LOG)_/.test(key)) delete process.env[key]
}

const packageRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')

test('public exports resolve', () => {
  assert.equal(typeof createAuthvora, 'function')
  assert.equal(typeof createAuthvoraHandler, 'function')
  assert.equal(typeof createMcpServer, 'function')
  assert.equal(typeof readManifest, 'function')
  assert.equal(typeof createTestContext, 'function')
  assert.equal(AUTHVORA_TYPES_VERSION, 0)
  assert.equal(NOT_IMPLEMENTED, 'NOT_IMPLEMENTED')
})

test('createAuthvora requires a database URL', () => {
  assert.throws(
    () => createAuthvora(),
    (error) => error instanceof Error && 'code' in error && error.code === 'INVALID_CONFIG',
  )
})

test('handler requires an AuthVora instance and mcp stays unimplemented', () => {
  assert.throws(
    () => createAuthvoraHandler(),
    (error) => error instanceof Error && 'code' in error && error.code === 'INVALID_CONFIG',
  )
  assert.throws(
    () => createMcpServer(),
    (error) => error instanceof Error && 'code' in error && error.code === 'NOT_IMPLEMENTED',
  )
})

test('manifest and testing placeholders', () => {
  const manifest = readManifest()
  assert.equal(manifest.version, 1)
  assert.ok(Array.isArray(manifest.features))
  assert.deepEqual(createTestContext(), { ready: false })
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
