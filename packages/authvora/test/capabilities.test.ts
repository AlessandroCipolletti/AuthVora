import assert from 'node:assert/strict'
import { existsSync, readFileSync } from 'node:fs'
import test from 'node:test'

interface CapabilityManifest {
  version: number
  features: Array<{ id: string; status: string; tests?: string[] }>
}

const ALLOWED = JSON.parse(readFileSync(new URL('../../../scripts/capabilities-allowlist.json', import.meta.url), 'utf8')) as Record<string, string[]>

test('tested capabilities match the allowlist and the agent copy', () => {
  const packageManifest = JSON.parse(readFileSync(new URL('../capabilities.json', import.meta.url), 'utf8')) as CapabilityManifest
  const agentManifest = JSON.parse(readFileSync(new URL('../../../docs/agents/capabilities.json', import.meta.url), 'utf8')) as CapabilityManifest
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
