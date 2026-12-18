import assert from 'node:assert/strict'
import test from 'node:test'
import { createAuthvora } from 'authvora/server'
import { assertBenchShape, benchConfig, hideAuthvoraEnv } from '../bench/config.ts'

test('bench config ignores host AUTHVORA environment', async () => {
  const previous = new Map<string, string | undefined>()
  for (const key of ['AUTHVORA_LOG_AUTH_EMAILS_TO_CONSOLE', 'AUTHVORA_SKIP_EMAIL_VERIFICATION', 'AUTHVORA_SECOND_FACTORS', 'AUTHVORA_WEBAUTHN_RP_ID', 'AUTHVORA_WEBAUTHN_ORIGIN', 'AUTHVORA_FEATURES']) {
    previous.set(key, process.env[key])
  }
  process.env.AUTHVORA_LOG_AUTH_EMAILS_TO_CONSOLE = 'true'
  process.env.AUTHVORA_SKIP_EMAIL_VERIFICATION = 'true'
  process.env.AUTHVORA_SECOND_FACTORS = 'totp'
  process.env.AUTHVORA_WEBAUTHN_RP_ID = 'evil.example'
  process.env.AUTHVORA_WEBAUTHN_ORIGIN = 'https://other.example'
  process.env.AUTHVORA_FEATURES = 'totp,tenancy'
  const restore = hideAuthvoraEnv()
  try {
    assert.equal(process.env.AUTHVORA_SECOND_FACTORS, undefined)
    const auth = await createAuthvora(benchConfig())
    try {
      const doctor = await auth.doctor()
      assertBenchShape(doctor.config)
    } finally {
      await auth.close()
    }
  } finally {
    restore()
    for (const [key, value] of previous) {
      if (value === undefined) delete process.env[key]
      else process.env[key] = value
    }
  }
  assert.equal(process.env.AUTHVORA_SECOND_FACTORS, previous.get('AUTHVORA_SECOND_FACTORS'))
  assert.equal(process.env.AUTHVORA_LOG_AUTH_EMAILS_TO_CONSOLE, previous.get('AUTHVORA_LOG_AUTH_EMAILS_TO_CONSOLE'))
})
