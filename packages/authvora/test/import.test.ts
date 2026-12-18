import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import { createAuthvora } from 'authvora/server'
import { defined } from './support.ts'

const packageRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const fixtures = path.join(packageRoot, 'test/fixtures/import')
const JWT = 'jwt-marker-value-with-enough-length-01'
const ADA = '11111111-1111-4111-8111-111111111111'
const GRACE = '22222222-2222-4222-8222-222222222222'
const NDJSON_USER = '66666666-6666-4666-8666-666666666666'
const TENANT = '33333333-3333-4333-8333-333333333333'
const ACTIVE_HASH = '$2b$04$2ZacoLntiaz6XC7QvMBFxOqQuB7pYMIog4dWdhWWwCkVHbAQrnEOe'

function runCli(args: string[], env: NodeJS.ProcessEnv) {
  return spawnSync(process.execPath, ['bin/authvora.js', ...args], {
    cwd: packageRoot,
    encoding: 'utf8',
    env,
  })
}

function envFor(databaseUrl: string, features: string): NodeJS.ProcessEnv {
  const env = { ...process.env }
  for (const key of Object.keys(env)) {
    if (key.startsWith('AUTHVORA_')) delete env[key]
  }
  env.AUTHVORA_DATABASE_URL = databaseUrl
  env.AUTHVORA_FEATURES = features
  env.AUTHVORA_LOGIN_METHODS = 'password'
  env.AUTHVORA_MODE = 'test'
  env.AUTHVORA_JWT_SECRET = JWT
  return env
}

function fixture(name: string) {
  return path.join(fixtures, name)
}

function body(name: string) {
  return JSON.parse(readFileSync(fixture(name), 'utf8'))
}

function count(db: DatabaseSync, sql: string, params: import('node:sqlite').SQLInputValue[] = []) {
  const row = db.prepare(sql).get(...params)
  return Number(defined(row).n)
}

test('help lists import', () => {
  const result = runCli(['--help'], process.env)
  assert.equal(result.status, 0)
  assert.match(result.stdout, /authvora import users\|tenants\|members --file/)
  assert.match(result.stdout, /does not import sessions/)
})

test('import fixtures preserve ids and bcrypt hashes and do not create sessions', async () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'authvora-import-'))
  const databaseUrl = `sqlite:${path.join(dir, 'auth.sqlite')}`
  const env = envFor(databaseUrl, 'oauth-google,tenancy')
  try {
    const migrated = runCli(['migrate'], env)
    assert.equal(migrated.status, 0, migrated.stdout + migrated.stderr)

    const users = JSON.parse(runCli(['import', 'users', '--file', fixture('users.json')], env).stdout)
    assert.equal(runCli(['import', 'users', '--file', fixture('users.json')], env).status, 0)
    assert.deepEqual(users, { kind: 'users', read: 2, created: 2, updated: 0 })
    const again = JSON.parse(runCli(['import', 'users', '--file', fixture('users.json')], env).stdout)
    assert.deepEqual(again, { kind: 'users', read: 2, created: 0, updated: 2 })
    const ndjson = JSON.parse(runCli(['import', 'users', '--file', fixture('users.ndjson')], env).stdout)
    assert.deepEqual(ndjson, { kind: 'users', read: 1, created: 1, updated: 0 })
    const tenants = JSON.parse(runCli(['import', 'tenants', '--file', fixture('tenants.json')], env).stdout)
    assert.deepEqual(tenants, { kind: 'tenants', read: 1, created: 1, updated: 0 })
    const members = JSON.parse(runCli(['import', 'members', '--file', fixture('members.json')], env).stdout)
    assert.deepEqual(members, { kind: 'members', read: 2, created: 2, updated: 0 })
    const membersAgain = JSON.parse(runCli(['import', 'members', '--file', fixture('members.json')], env).stdout)
    assert.deepEqual(membersAgain, { kind: 'members', read: 2, created: 0, updated: 2 })

    const db = new DatabaseSync(databaseUrl.slice('sqlite:'.length))
    try {
      const passwords = db.prepare(
        'SELECT id, password_hash, active FROM authvora_user_passwords WHERE user_id = ? ORDER BY created_at',
      ).all(ADA)
      assert.equal(passwords.length, 2)
      const active = passwords.find((row) => row.id === 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa')
      assert.equal(defined(active).password_hash, ACTIVE_HASH)
      assert.equal(Number(defined(active).active), 1)
      assert.equal(count(db, 'SELECT COUNT(*) AS n FROM authvora_sessions'), 0)
      const identity = db.prepare('SELECT provider, subject, email FROM authvora_oauth_identities WHERE user_id = ?').get(GRACE)
      assert.equal(defined(identity).provider, 'google')
      assert.equal(defined(identity).subject, 'google-subject-imported')
      const tenant = db.prepare('SELECT founder_user_id, name FROM authvora_tenants WHERE id = ?').get(TENANT)
      assert.equal(defined(tenant).founder_user_id, ADA)
      assert.equal(defined(tenant).name, 'Northwind')
      const member = db.prepare('SELECT role FROM authvora_tenant_members WHERE id = ?').get('55555555-5555-4555-8555-555555555555')
      assert.equal(defined(member).role, 'member')
      assert.equal(count(db, 'SELECT COUNT(*) AS n FROM authvora_users WHERE id = ?', [NDJSON_USER]), 1)
    } finally {
      db.close()
    }

    const auth = createAuthvora({
      storage: { databaseUrl },
      features: ['oauth-google', 'tenancy'],
      featureEnv: null,
      mode: 'test',
      loginMethods: ['password'],
      jwtSecret: JWT,
      autoMigrate: false,
      bcryptCost: 4,
    })
    try {
      const session = await auth.users.login({ email: 'ada.imported@example.com', password: 'Password1' })
      assert.equal(session.user.id, ADA)
      assert.equal(session.user.email, 'ada.imported@example.com')
      assert.equal(session.user.firstName, 'Ada')
      assert.equal(typeof session.user.emailVerifiedAt, 'string')
      for (const name of ['sessions.json', 'argon2i.json', 'email-only.json', 'plaintext.json']) {
        const error = await auth.import.users(body(name)).then(() => undefined, (caught) => caught)
        assert.equal(error.code, 'INVALID_INPUT', name)
      }
      const argon2 = await auth.import.users(body('argon2.json'))
      assert.deepEqual(argon2, { kind: 'users', read: 1, created: 1, updated: 0 })
      const emailOnly = await auth.import.users(body('email-only.json')).then(() => undefined, (caught) => caught)
      assert.match(emailOnly.message, /provider and subject/)
    } finally {
      await auth.close()
    }

    const after = new DatabaseSync(databaseUrl.slice('sqlite:'.length))
    try {
      assert.equal(count(after, 'SELECT COUNT(*) AS n FROM authvora_users'), 4)
      assert.equal(count(after, 'SELECT COUNT(*) AS n FROM authvora_sessions'), 1)
      assert.equal(count(after, 'SELECT COUNT(*) AS n FROM authvora_user_passwords WHERE user_id = ?', [ADA]), 2)
      const imported = after.prepare('SELECT password_hash FROM authvora_user_passwords WHERE user_id = ?').get('99999999-9999-4999-8999-999999999999') as { password_hash: string }
      assert.equal(imported.password_hash, '$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$RXhhbXBsZUhhc2hWYWx1ZQ')
    } finally {
      after.close()
    }
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('import does not migrate, and tenants require tenancy', () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'authvora-import-gate-'))
  const databaseUrl = `sqlite:${path.join(dir, 'auth.sqlite')}`
  try {
    const pending = runCli(['import', 'users', '--file', fixture('users.json')], envFor(databaseUrl, 'oauth-google,tenancy'))
    assert.equal(pending.status, 1, pending.stdout + pending.stderr)
    assert.equal(JSON.parse(pending.stdout).code, 'MIGRATIONS_PENDING')

    const migrated = runCli(['migrate'], envFor(databaseUrl, ''))
    assert.equal(migrated.status, 0, migrated.stdout + migrated.stderr)
    const tenants = runCli(['import', 'tenants', '--file', fixture('tenants.json')], envFor(databaseUrl, ''))
    assert.equal(tenants.status, 1, tenants.stdout + tenants.stderr)
    assert.equal(JSON.parse(tenants.stdout).code, 'FEATURE_DISABLED')

    const missing = runCli(['import', 'users'], envFor(databaseUrl, ''))
    assert.equal(missing.status, 1)
    assert.match(JSON.parse(missing.stdout).message, /--file is required/)
    const unknown = runCli(['import', 'sessions', '--file', fixture('sessions.json')], envFor(databaseUrl, ''))
    assert.equal(unknown.status, 1)
    assert.match(JSON.parse(unknown.stdout).message, /users, tenants, or members/)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})
