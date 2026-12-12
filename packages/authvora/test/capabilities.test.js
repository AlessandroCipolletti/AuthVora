import assert from 'node:assert/strict'
import { existsSync, readFileSync } from 'node:fs'
import test from 'node:test'

const ALLOWED = {
  core: ['identity.test.js'],
  'email-verification': ['email-verification.test.js'],
  'password-reset': ['password-reset.test.js'],
  'oauth-google': ['oauth.test.js'],
  'oauth-facebook': ['oauth.test.js'],
  'oauth-github': ['oauth.test.js'],
  'oauth-apple': ['oauth.test.js'],
  passkeys: ['passkeys.test.js'],
  totp: ['totp.test.js'],
  'email-otp': ['email-otp.test.js'],
  tenancy: ['tenancy.test.js'],
  'tenant-api-keys': ['lifecycle.test.js'],
  'account-lifecycle': ['lifecycle.test.js'],
  'admin-users': ['lifecycle.test.js'],
  'login-abuse-protection': ['abuse.test.js'],
  'mcp-oauth': ['mcp.test.js'],
  webhooks: ['webhooks.test.js'],
}

test('tested capabilities match the allowlist and the agent copy', () => {
  const packageManifest = JSON.parse(readFileSync(new URL('../capabilities.json', import.meta.url), 'utf8'))
  const agentManifest = JSON.parse(readFileSync(new URL('../../../docs/agents/capabilities.json', import.meta.url), 'utf8'))
  assert.deepEqual(packageManifest, agentManifest)
  assert.equal(packageManifest.version, 1)
  for (const feature of packageManifest.features) {
    if (feature.status !== 'tested') continue
    assert.deepEqual(feature.tests, ALLOWED[feature.id], `${feature.id} is tested without an allowlist entry`)
    for (const file of feature.tests) {
      assert.equal(existsSync(new URL(`./${file}`, import.meta.url)), true, file)
    }
  }
  assert.equal(packageManifest.features.some((feature) => feature.id === 'core' && feature.status === 'tested'), true)
})
