import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import { createAuthvora } from 'authvora/server'

for (const key of Object.keys(process.env)) {
  if (/^AUTHVORA_(GOOGLE|FACEBOOK|GITHUB|APPLE|OAUTH|TOTP|WEBAUTHN|EMAIL_OTP|PUBLIC|LOG|MCP)_/.test(key)) delete process.env[key]
}

const packageRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const coreTables = [
  'authvora_schema_migrations',
  'authvora_features',
  'authvora_users',
  'authvora_user_passwords',
  'authvora_sessions',
  'authvora_session_accesses',
  'authvora_audit_logs',
]

function open(overrides = {}) {
  return createAuthvora({
    storage: { databaseUrl: 'sqlite::memory:' },
    features: [],
    featureEnv: null,
    mode: 'test',
    loginMethods: ['password'],
    secondFactors: [],
    oauth: {},
    ...overrides,
  })
}

function cliEnv(databaseUrl) {
  const env = { ...process.env }
  delete env.AUTHVORA_SQLITE
  env.AUTHVORA_DATABASE_URL = databaseUrl
  env.AUTHVORA_FEATURES = ''
  env.AUTHVORA_LOGIN_METHODS = 'password'
  env.AUTHVORA_SECOND_FACTORS = ''
  env.AUTHVORA_MODE = 'test'
  for (const key of Object.keys(env)) {
    if (/^AUTHVORA_(GOOGLE|FACEBOOK|GITHUB|APPLE|OAUTH|TOTP|WEBAUTHN|EMAIL_OTP|PUBLIC|LOG|MCP)_/.test(key)) delete env[key]
  }
  env.AUTHVORA_JWT_SECRET = ''
  return env
}

function runCli(args, env) {
  return spawnSync(process.execPath, ['bin/authvora.js', ...args], {
    cwd: packageRoot,
    encoding: 'utf8',
    env,
  })
}

test('registry lists features and keeps core always on', async () => {
  const auth = open()
  try {
    const catalog = auth.features.list()
    assert.equal(catalog.core.alwaysOn, true)
    assert.deepEqual(catalog.core.tables, coreTables)
    assert.equal(catalog.features.some((feature) => feature.id === 'core'), false)
    assert.equal(catalog.features.some((feature) => feature.id === 'tenancy'), true)
    assert.equal(catalog.features.some((feature) => feature.id === 'webhooks'), true)
    assert.ok(catalog.unsupported.includes('oauth-discord'))
    assert.ok(catalog.unsupported.includes('email-change'))
    assert.ok(catalog.unsupported.includes('saml-sso'))
    assert.equal(typeof auth.users.signup, 'function')
    assert.equal(typeof auth.sessions.refresh, 'function')
  } finally {
    await auth.close()
  }
})

test('sqlite memory migrate is idempotent and skips optional tables', async () => {
  const auth = open({ features: ['oauth-google'] })
  try {
    const before = await auth.doctor()
    assert.equal(before.ok, false)
    assert.equal(before.config.autoMigrate, false)
    assert.ok(before.missingTables.includes('authvora_users'))

    const first = await auth.migrate()
    assert.equal(first.migrated, true)
    assert.deepEqual(first.pending, [])
    assert.deepEqual(first.changed, ['core', 'oauth-google'])
    const oauth = first.features.find((feature) => feature.feature === 'oauth-google')
    const core = first.features.find((feature) => feature.feature === 'core')
    assert.equal(core.version, 1)
    assert.equal(oauth.version, 1)
    assert.equal(oauth.applied, true)

    const second = await auth.migrate()
    assert.equal(second.migrated, true)
    assert.deepEqual(second.changed, [])
    assert.deepEqual(second.pending, [])

    const doctor = await auth.doctor()
    assert.equal(doctor.ok, true)
    assert.deepEqual(doctor.missingTables, [])
    for (const table of coreTables) assert.ok(doctor.presentTables.includes(table), table)
    assert.equal(doctor.presentTables.includes('authvora_oauth_identities'), true)
    assert.equal(doctor.presentTables.includes('authvora_oauth_states'), true)
    assert.equal(doctor.presentTables.includes('authvora_oauth_exchange_codes'), true)
    assert.ok(doctor.warnings.includes('OAUTH_METHOD_UNLISTED'))
  } finally {
    await auth.close()
  }
})

test('sqlite file migrate is idempotent', async () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'authvora-file-'))
  const databaseUrl = `sqlite:${path.join(dir, 'authvora.sqlite')}`
  const auth = open({ storage: { databaseUrl } })
  try {
    const first = await auth.migrate()
    const second = await auth.migrate()
    assert.equal(first.migrated, true)
    assert.deepEqual(first.changed, ['core'])
    assert.deepEqual(second.changed, [])
    const doctor = await auth.doctor()
    assert.equal(doctor.ok, true)
    assert.equal(doctor.sqliteImplementation === 'better-sqlite3' || doctor.sqliteImplementation === 'node:sqlite', true)
  } finally {
    await auth.close()
    rmSync(dir, { recursive: true, force: true })
  }
})

test('autoMigrate true applies core before doctor', async () => {
  const auth = open({ autoMigrate: true })
  try {
    const doctor = await auth.doctor()
    assert.equal(doctor.ok, true)
    assert.equal(doctor.config.autoMigrate, true)
    assert.deepEqual(doctor.missingTables, [])
  } finally {
    await auth.close()
  }
})

test('node:sqlite is a doctor warning', async () => {
  const auth = open({ storage: { databaseUrl: 'sqlite::memory:', sqlite: 'node:sqlite' }, autoMigrate: true })
  try {
    const doctor = await auth.doctor()
    assert.equal(doctor.ok, true)
    assert.equal(doctor.sqliteImplementation, 'node:sqlite')
    assert.ok(doctor.warnings.includes('SQLITE_DRIVER_FALLBACK'))
  } finally {
    await auth.close()
  }
})

test('feature selection and login methods fail closed', () => {
  const base = {
    storage: { databaseUrl: 'sqlite::memory:' },
    featureEnv: null,
    mode: 'test',
    loginMethods: ['password'],
    secondFactors: [],
  }
  assert.throws(() => createAuthvora({ ...base, features: ['nope'] }), (error) => error.code === 'UNKNOWN_FEATURE')
  assert.throws(() => createAuthvora({ ...base, features: ['oauth-discord'] }), (error) => error.code === 'UNSUPPORTED_FEATURE')
  assert.throws(() => createAuthvora({ ...base, features: ['tenant-api-keys'] }), (error) => error.code === 'FEATURE_DEPENDENCY_MISSING')
  assert.throws(
    () => createAuthvora({ ...base, features: [], loginMethods: ['google'] }),
    (error) => error.code === 'LOGIN_METHOD_FEATURE_DISABLED',
  )
})

test('doctor rejects a weak jwt secret outside test mode and redacts secrets', async () => {
  const weak = open({ mode: 'production', jwtSecret: 'xyzzy', autoMigrate: true })
  try {
    const doctor = await weak.doctor()
    assert.equal(doctor.ok, false)
    assert.ok(doctor.checks.some((check) => check.code === 'JWT_SECRET_WEAK'))
    assert.equal(JSON.stringify(doctor).includes('xyzzy'), false)
  } finally {
    await weak.close()
  }

  const dev = open({ mode: 'development', autoMigrate: true, jwtSecret: '' })
  try {
    const doctor = await dev.doctor()
    assert.equal(doctor.ok, true)
    assert.ok(doctor.warnings.includes('JWT_SECRET_MISSING'))
  } finally {
    await dev.close()
  }

  const secret = 'jwt-marker-value-with-enough-length-01'
  const redacted = createAuthvora({
    storage: { databaseUrl: 'postgres://user:db-password-marker@127.0.0.1:1/authvora' },
    features: [],
    featureEnv: null,
    mode: 'test',
    loginMethods: ['password'],
    secondFactors: [],
    jwtSecret: secret,
  })
  try {
    const config = redacted.redactedConfig()
    const encoded = JSON.stringify(config)
    assert.equal(config.databaseUrl, 'redacted')
    assert.equal(config.hasJwtSecret, true)
    assert.equal(encoded.includes('db-password-marker'), false)
    assert.equal(encoded.includes('jwt-marker'), false)
  } finally {
    await redacted.close()
  }
})

test('cli migrate status and doctor on a sqlite file', () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'authvora-cli-'))
  const databaseUrl = `sqlite:${path.join(dir, 'authvora.sqlite')}`
  const env = cliEnv(databaseUrl)
  try {
    const early = runCli(['doctor'], env)
    assert.equal(early.status, 1, early.stdout + early.stderr)
    const first = runCli(['migrate'], env)
    assert.equal(first.status, 0, first.stdout + first.stderr)
    const firstBody = JSON.parse(first.stdout)
    assert.equal(firstBody.migrated, true)
    assert.deepEqual(firstBody.changed, ['core'])
    const second = runCli(['migrate'], env)
    assert.equal(second.status, 0, second.stdout + second.stderr)
    assert.deepEqual(JSON.parse(second.stdout).changed, [])
    const status = runCli(['migrate', 'status'], env)
    assert.equal(status.status, 0, status.stdout + status.stderr)
    const report = JSON.parse(status.stdout)
    assert.equal(report.migrated, true)
    assert.deepEqual(report.pending, [])
    const doctor = runCli(['doctor'], env)
    assert.equal(doctor.status, 0, doctor.stdout + doctor.stderr)
    const doctorBody = JSON.parse(doctor.stdout)
    assert.equal(doctorBody.ok, true)
    assert.deepEqual(doctorBody.missingTables, [])
    const list = runCli(['features', 'list'], env)
    assert.equal(list.status, 0, list.stdout)
    const catalog = JSON.parse(list.stdout)
    assert.equal(catalog.core.alwaysOn, true)
    const enable = runCli(['features', 'enable', 'tenancy', '--plan'], env)
    assert.equal(enable.status, 0, enable.stdout + enable.stderr)
    const plan = JSON.parse(enable.stdout)
    assert.equal(plan.apply, false)
    assert.equal(plan.action, 'enable')
    assert.equal(plan.changesDatabase, false)
    assert.ok(plan.tables.includes('authvora_tenants'))
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})
