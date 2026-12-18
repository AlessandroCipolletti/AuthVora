import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import { AUTHVORA_VERSION, createAuthvora } from 'authvora/server'
import { readManifest } from 'authvora/manifest'
import { nested, requireRecord } from './support.ts'

for (const key of Object.keys(process.env)) {
  if (/^AUTHVORA_(GOOGLE|FACEBOOK|GITHUB|APPLE|OAUTH|TOTP|WEBAUTHN|EMAIL_OTP|PUBLIC|LOG|MCP|WEBHOOK)_/.test(key)) delete process.env[key]
}

const packageRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const repoRoot = path.resolve(packageRoot, '../..')
const JWT = 'jwt-marker-value-with-enough-length-01'
const PEPPER = 'totp-pepper-marker-value-with-entropy'
const GOOGLE = 'google-client-secret-marker-value'
const APPLE = 'apple-private-key-marker-value-xyz'
const WEBHOOK = 'webhook-encryption-marker-value-ok'
const DB_PASSWORD = 'db-password-marker'

function runCli(args: string[], env: NodeJS.ProcessEnv, cwd = packageRoot) {
  return spawnSync(process.execPath, ['bin/authvora.js', ...args], {
    cwd,
    encoding: 'utf8',
    env,
  })
}

function cleanEnv(databaseUrl: string): NodeJS.ProcessEnv {
  const env = { ...process.env }
  for (const key of Object.keys(env)) {
    if (key.startsWith('AUTHVORA_')) delete env[key]
  }
  env.AUTHVORA_DATABASE_URL = databaseUrl
  env.AUTHVORA_FEATURES = ''
  env.AUTHVORA_LOGIN_METHODS = 'password'
  env.AUTHVORA_SECOND_FACTORS = ''
  env.AUTHVORA_MODE = 'test'
  env.AUTHVORA_JWT_SECRET = JWT
  return env
}

function tables(file: string) {
  const db = new DatabaseSync(file)
  try {
    return db.prepare("SELECT name FROM sqlite_master WHERE type = 'table'").all().map((row) => row.name)
  } finally {
    db.close()
  }
}

test('help lists inspect, init, manifest, and webhooks deliver', () => {
  const result = runCli(['--help'], process.env)
  assert.equal(result.status, 0)
  assert.match(result.stdout, new RegExp(`^authvora ${AUTHVORA_VERSION.replaceAll('.', '\\.')}\\n`))
  assert.match(result.stdout, /authvora inspect/)
  assert.match(result.stdout, /authvora init/)
  assert.match(result.stdout, /authvora manifest/)
  assert.match(result.stdout, /authvora webhooks deliver/)
  assert.match(result.stdout, /features enable/)
  assert.match(result.stdout, /features disable/)
  assert.match(result.stdout, /authvora migrate/)
})

test('inspect omits secrets and reports payvora and filevora', () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'authvora-inspect-'))
  const secretUrl = `postgres://user:${DB_PASSWORD}@127.0.0.1:1/authvora`
  try {
    writeFileSync(path.join(dir, 'package.json'), JSON.stringify({
      dependencies: { express: '4.0.0', payvora: '1.0.0', filevora: '1.0.0' },
    }))
    writeFileSync(path.join(dir, 'pnpm-lock.yaml'), '')
    writeFileSync(path.join(dir, '.env'), `AUTHVORA_DATABASE_URL=${secretUrl}\nAUTHVORA_JWT_SECRET=${JWT}\n`)
    const result = runCli(['inspect', '--cwd', dir, '--json'], cleanEnv(''))
    assert.equal(result.status, 0, result.stdout + result.stderr)
    const body = JSON.parse(result.stdout)
    assert.equal(body.packageManager, 'pnpm')
    assert.equal(body.framework, 'express')
    assert.equal(body.hasPayvora, true)
    assert.equal(body.hasFilevora, true)
    assert.equal(body.hasAuthvora, false)
    assert.equal(body.databaseUrlSet, true)
    assert.equal(body.envFile, true)
    const text = result.stdout
    assert.equal(text.includes(DB_PASSWORD), false)
    assert.equal(text.includes(JWT), false)
    assert.equal(text.includes(secretUrl), false)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('init dry-run prints a plan and apply does not clobber without force', () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'authvora-init-'))
  const env = cleanEnv(`postgres://user:${DB_PASSWORD}@127.0.0.1:1/authvora`)
  try {
    const dry = runCli(['init', '--dry-run', '--cwd', dir, '--recipe', 'express'], env)
    assert.equal(dry.status, 0, dry.stdout + dry.stderr)
    const plan = JSON.parse(dry.stdout)
    assert.equal(plan.dryRun, true)
    assert.equal(plan.recipe, 'express')
    assert.deepEqual(plan.files, ['authvora.host.example.ts', '.env.authvora.example', 'README.authvora.md'])
    assert.equal(dry.stdout.includes(DB_PASSWORD), false)
    assert.equal(dry.stdout.includes(JWT), false)
    assert.throws(() => readFileSync(path.join(dir, 'authvora.host.example.ts')))

    const both = runCli(['init', '--dry-run', '--apply', '--cwd', dir], env)
    assert.equal(both.status, 1)
    assert.equal(JSON.parse(both.stdout).code, 'INVALID_INPUT')

    const apply = runCli(['init', '--apply', '--cwd', dir, '--recipe', 'node'], env)
    assert.equal(apply.status, 0, apply.stdout + apply.stderr)
    const wrote = JSON.parse(apply.stdout)
    assert.equal(wrote.dryRun, false)
    assert.deepEqual(wrote.wrote, plan.files)
    const example = readFileSync(path.join(dir, '.env.authvora.example'), 'utf8')
    const host = readFileSync(path.join(dir, 'authvora.host.example.ts'), 'utf8')
    assert.match(example, /AUTHVORA_JWT_SECRET=replace-with-at-least-32-random-characters/)
    assert.equal(example.includes(JWT), false)
    assert.equal(example.includes(DB_PASSWORD), false)
    assert.equal(host.includes(JWT), false)
    assert.match(host, /createAuthvora/)

    writeFileSync(path.join(dir, 'README.authvora.md'), 'keep me\n')
    const again = runCli(['init', '--apply', '--cwd', dir], env)
    assert.equal(again.status, 0, again.stdout + again.stderr)
    const skipped = JSON.parse(again.stdout)
    assert.deepEqual(skipped.wrote, [])
    assert.ok(skipped.skipped.includes('README.authvora.md'))
    assert.equal(readFileSync(path.join(dir, 'README.authvora.md'), 'utf8'), 'keep me\n')

    const forced = runCli(['init', '--apply', '--force', '--cwd', dir], env)
    assert.equal(forced.status, 0, forced.stdout + forced.stderr)
    assert.match(readFileSync(path.join(dir, 'README.authvora.md'), 'utf8'), /authvora doctor/)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('manifest json matches capabilities', () => {
  const result = runCli(['manifest', '--json'], cleanEnv('sqlite::memory:'))
  assert.equal(result.status, 0, result.stdout)
  assert.deepEqual(JSON.parse(result.stdout), readManifest())
})

test('doctor json redacts secrets and reports the mail adapter', async () => {
  const auth = createAuthvora({
    storage: { databaseUrl: 'sqlite::memory:' },
    features: ['email-verification', 'oauth-google', 'oauth-apple', 'totp', 'webhooks'],
    featureEnv: null,
    mode: 'test',
    loginMethods: ['password'],
    secondFactors: [],
    oauth: {
      google: { clientId: 'gid', clientSecret: GOOGLE, redirectUri: 'https://app.example/google' },
      apple: { clientId: 'aid', teamId: 'team', keyId: 'key', privateKey: APPLE, redirectUri: 'https://app.example/apple' },
    },
    jwtSecret: JWT,
    totpPepper: PEPPER,
    webhooks: { encryptionKey: WEBHOOK },
    hooks: { sendMail: async () => {} },
    bcryptCost: 4,
    autoMigrate: true,
  })
  try {
    const report = await auth.doctor()
    const text = JSON.stringify(report)
    assert.equal(text.includes(JWT), false)
    assert.equal(text.includes(PEPPER), false)
    assert.equal(text.includes(GOOGLE), false)
    assert.equal(text.includes(APPLE), false)
    assert.equal(text.includes(WEBHOOK), false)
    assert.equal(requireRecord(report.config).hasJwtSecret, true)
    assert.equal(requireRecord(report.config).hasTotpPepper, true)
    assert.equal(requireRecord(report.config).hasWebhookEncryptionKey, true)
    assert.equal(nested(report.config, 'oauth', 'google', 'configured'), true)
    assert.equal(nested(report.config, 'oauth', 'apple', 'hasPrivateKey'), true)
    assert.ok(report.checks.some((check) => check.code === 'MAIL_ADAPTER_READY' && check.ok))
  } finally {
    await auth.close()
  }
})

test('cli doctor redacts env secrets and warns when sendMail is not visible', () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'authvora-doctor-'))
  const file = path.join(dir, 'authvora.sqlite')
  const env = cleanEnv(`sqlite:${file}`)
  env.AUTHVORA_FEATURES = 'email-verification,webhooks'
  env.AUTHVORA_WEBHOOK_ENCRYPTION_KEY = WEBHOOK
  env.AUTHVORA_GOOGLE_CLIENT_SECRET = GOOGLE
  try {
    const migrated = runCli(['migrate'], env)
    assert.equal(migrated.status, 0, migrated.stdout + migrated.stderr)
    const doctor = runCli(['doctor', '--json'], env)
    assert.equal(doctor.status, 0, doctor.stdout + doctor.stderr)
    const report = JSON.parse(doctor.stdout)
    assert.equal(doctor.stdout.includes(JWT), false)
    assert.equal(doctor.stdout.includes(WEBHOOK), false)
    assert.equal(doctor.stdout.includes(GOOGLE), false)
    assert.equal(requireRecord(report.config).hasJwtSecret, true)
    assert.equal(requireRecord(report.config).hasWebhookEncryptionKey, true)
    assert.ok(report.warnings.includes('MAIL_ADAPTER_MISSING'))
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('features enable plan does not migrate and apply does not drop on disable', () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'authvora-features-'))
  const file = path.join(dir, 'authvora.sqlite')
  const env = cleanEnv(`sqlite:${file}`)
  try {
    const migrated = runCli(['migrate'], env)
    assert.equal(migrated.status, 0, migrated.stdout + migrated.stderr)
    const plan = runCli(['features', 'enable', 'tenant-api-keys', '--plan'], env)
    assert.equal(plan.status, 0, plan.stdout + plan.stderr)
    const planned = JSON.parse(plan.stdout)
    assert.equal(planned.apply, false)
    assert.equal(planned.changesDatabase, false)
    assert.deepEqual(planned.dependencies, ['tenancy'])
    assert.ok(planned.tables.includes('authvora_tenants'))
    assert.ok(planned.tables.includes('authvora_tenant_api_keys'))
    assert.equal(tables(file).includes('authvora_tenants'), false)

    const missing = runCli(['features', 'enable', 'tenancy', '--apply'], { ...env, AUTHVORA_DATABASE_URL: '' })
    assert.equal(missing.status, 1)
    assert.equal(JSON.parse(missing.stdout).code, 'INVALID_CONFIG')

    const unknown = runCli(['features', 'enable', 'nope', '--plan'], env)
    assert.equal(unknown.status, 1)
    assert.equal(JSON.parse(unknown.stdout).code, 'UNKNOWN_FEATURE')

    const apply = runCli(['features', 'enable', 'tenancy', '--apply'], env)
    assert.equal(apply.status, 0, apply.stdout + apply.stderr)
    const applied = JSON.parse(apply.stdout)
    assert.equal(applied.apply, true)
    assert.equal(applied.unchanged, false)
    assert.equal(applied.changesDatabase, true)
    assert.equal(tables(file).includes('authvora_tenants'), true)

    const second = runCli(['features', 'enable', 'tenancy', '--apply'], { ...env, AUTHVORA_FEATURES: 'tenancy' })
    assert.equal(second.status, 0, second.stdout + second.stderr)
    assert.equal(JSON.parse(second.stdout).unchanged, true)

    const disable = runCli(['features', 'disable', 'tenancy', '--apply'], { ...env, AUTHVORA_FEATURES: 'tenancy' })
    assert.equal(disable.status, 1, disable.stdout + disable.stderr)
    assert.equal(JSON.parse(disable.stdout).code, 'INVALID_INPUT')
    assert.equal(tables(file).includes('authvora_tenants'), true)

    const plannedDisable = runCli(['features', 'disable', 'tenancy', '--plan'], { ...env, AUTHVORA_FEATURES: 'tenancy' })
    assert.equal(plannedDisable.status, 0, plannedDisable.stdout + plannedDisable.stderr)
    const disabled = JSON.parse(plannedDisable.stdout)
    assert.equal(disabled.apply, false)
    assert.equal(disabled.changesDatabase, false)
    assert.equal(disabled.droppedTables, false)
    assert.equal(disabled.blocked, false)
    assert.equal(tables(file).includes('authvora_tenants'), true)

    const blocked = runCli(['features', 'disable', 'tenancy', '--plan'], { ...env, AUTHVORA_FEATURES: 'tenancy,tenant-api-keys' })
    assert.equal(blocked.status, 0, blocked.stdout + blocked.stderr)
    const block = JSON.parse(blocked.stdout)
    assert.equal(block.blocked, true)
    assert.deepEqual(block.dependents, ['tenant-api-keys'])
    assert.equal(tables(file).includes('authvora_tenants'), true)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('features flag replaces the current selection and does not name extra enable ids', () => {
  const env = cleanEnv('sqlite::memory:')
  env.AUTHVORA_FEATURES = 'webhooks'
  const plan = runCli(['features', 'enable', 'email-otp', '--features', 'tenancy', '--plan'], env)
  assert.equal(plan.status, 0, plan.stdout + plan.stderr)
  const body = JSON.parse(plan.stdout)
  assert.deepEqual(body.features, ['email-otp'])
  assert.equal(body.features.includes('tenancy'), false)
  assert.equal(body.features.includes('webhooks'), false)
  assert.match(body.authvoraFeatures, /tenancy/)
  assert.match(body.authvoraFeatures, /email-otp/)
  assert.equal(body.authvoraFeatures.includes('webhooks'), false)
})

test('production doctor rejects the init JWT sample and redacts credentialed urls', async () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'authvora-doctor-weak-'))
  const file = path.join(dir, 'authvora.sqlite')
  const sample = 'replace-with-at-least-32-random-characters'
  const env = cleanEnv(`sqlite:${file}`)
  env.AUTHVORA_MODE = 'production'
  env.AUTHVORA_JWT_SECRET = sample
  try {
    const migrated = runCli(['migrate'], env)
    assert.equal(migrated.status, 0, migrated.stdout + migrated.stderr)
    const doctor = runCli(['doctor', '--json'], env)
    assert.equal(doctor.status, 1, doctor.stdout + doctor.stderr)
    const report = JSON.parse(doctor.stdout) as {
      ok: boolean
      checks: Array<{ code: string }>
      config: Record<string, unknown> | null
    }
    assert.equal(report.ok, false)
    assert.ok(report.checks.some((check) => check.code === 'JWT_SECRET_WEAK'))
    assert.equal(doctor.stdout.includes(sample), false)
    assert.equal(requireRecord(report.config).hasJwtSecret, true)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }

  const suffixed = `postgres://user:${DB_PASSWORD}@127.0.0.1:1/authvora.sqlite`
  const auth = createAuthvora({
    storage: { databaseUrl: suffixed },
    features: [],
    featureEnv: null,
    mode: 'test',
    loginMethods: ['password'],
    secondFactors: [],
    jwtSecret: JWT,
    bcryptCost: 4,
  })
  try {
    const encoded = JSON.stringify(await auth.doctor())
    assert.equal(auth.redactedConfig().databaseUrl, 'redacted')
    assert.equal(encoded.includes(DB_PASSWORD), false)
    assert.equal(encoded.includes(JWT), false)
  } finally {
    await auth.close()
  }

})

test('examples answer login-methods', () => {
  const examples = [
    ['examples/node-sqlite/server.ts', 'node-sqlite'],
    ['examples/express-minimal/server.ts', 'express-minimal'],
    ['examples/nestjs-minimal/main.ts', 'nestjs-minimal'],
    ['examples/next-app-router/server.ts', 'next-app-router'],
  ]
  for (const [file, name] of examples) {
    const result = spawnSync(process.execPath, ['--experimental-strip-types', file, '--check'], {
      cwd: repoRoot,
      encoding: 'utf8',
      env: cleanEnv('sqlite::memory:'),
      timeout: 20000,
    })
    assert.equal(result.status, 0, `${name}\n${result.stdout}\n${result.stderr}`)
    assert.equal(JSON.parse(result.stdout).example, name)
  }
})
