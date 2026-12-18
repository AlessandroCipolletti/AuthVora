import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import test from 'node:test'
import { AuthvoraError, createAuthvora, type AuthvoraConfigInput, type SignupInput } from 'authvora/server'
import { ARGON2_PACKAGE, hashPassword, passwordsMatch, withArgon2Loader, type PasswordHashOptions } from '../dist/identity/password.js'
import { defined, present, rejected } from './support.ts'

const SECRET = 'test-secret-test-secret-test-secret'
const STRONG = 'production-jwt-secret-with-entropy-01'
const PASSWORD = 'Password1'
const ARGON2_HASH = '$argon2id$v=19$m=32,t=1,p=1$c2FsdHNhbHRzYWx0$RXhhbXBsZUhhc2hWYWx1ZQ'

const tinyArgon2: PasswordHashOptions = {
  algorithm: 'argon2id',
  bcryptCost: 4,
  argon2: { memoryKib: 32, timeCost: 1, parallelism: 1 },
}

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

function signupInput(email = 'ada@example.com', extra: Partial<SignupInput> = {}): SignupInput {
  return { email, password: PASSWORD, acceptedTermsAndPrivacy: true, ...extra }
}

function fileDatabase(): { dir: string; databaseUrl: string } {
  const dir = mkdtempSync(path.join(tmpdir(), 'authvora-hash-'))
  return { dir, databaseUrl: `sqlite:${path.join(dir, 'auth.sqlite')}` }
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

test('argon2id signup verifies and a later bcrypt login is rehashed', async () => {
  const { dir, databaseUrl } = fileDatabase()
  try {
    const argon = open({ storage: { databaseUrl }, passwordHash: 'argon2id', passwordPolicy: () => true })
    try {
      await argon.users.signup(signupInput('argon@example.com', { password: `A${'a'.repeat(79)}1` }))
      const tooLong = await rejected(argon.users.signup(signupInput('long@example.com', { password: 'a'.repeat(300) })))
      assert.equal(tooLong.code, 'PASSWORD_TOO_WEAK')
      assert.ok(Array.isArray(tooLong.details.missing) && tooLong.details.missing.includes('maxLength'))
      await argon.users.login({ email: 'argon@example.com', password: `A${'a'.repeat(79)}1` })
    } finally {
      await argon.close()
    }

    const bcrypt = open({ storage: { databaseUrl } })
    try {
      await bcrypt.users.signup(signupInput('bcrypt@example.com'))
    } finally {
      await bcrypt.close()
    }

    const upgraded = open({ storage: { databaseUrl }, passwordHash: 'argon2id' })
    try {
      const session = await upgraded.users.login({ email: 'bcrypt@example.com', password: PASSWORD })
      assert.equal(session.user.email, 'bcrypt@example.com')
      const again = await upgraded.users.login({ email: 'bcrypt@example.com', password: PASSWORD })
      assert.equal(again.user.id, session.user.id)
    } finally {
      await upgraded.close()
    }

    const db = new DatabaseSync(databaseUrl.slice('sqlite:'.length))
    try {
      const rows = db.prepare('SELECT password_hash, active FROM authvora_user_passwords WHERE user_id = (SELECT id FROM authvora_users WHERE email = ?) ORDER BY active DESC').all('bcrypt@example.com') as Array<{ password_hash: string; active: number }>
      assert.equal(rows.length, 2)
      assert.match(present(defined(rows[0]).password_hash), /^\$argon2id\$/)
      assert.equal(defined(rows[0]).active, 1)
      assert.match(present(defined(rows[1]).password_hash), /^\$2[aby]\$/)
      assert.equal(defined(rows[1]).active, 0)
    } finally {
      db.close()
    }
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('unknown-email login still runs an argon2id compare', async () => {
  const auth = open({ passwordHash: 'argon2id' })
  const real = new Function('moduleName', 'return import(moduleName)') as (moduleName: string) => Promise<unknown>
  let loads = 0
  try {
    await withArgon2Loader(async (moduleName) => {
      loads += 1
      return real(moduleName)
    }, async () => {
      const missed = await rejected(auth.users.login({ email: 'missing@example.com', password: PASSWORD }))
      assert.equal(missed.code, 'INVALID_CREDENTIALS')
    })
    assert.ok(loads >= 1)
  } finally {
    await auth.close()
  }
})

test('a missing argon2 module fails and does not verify an argon2id hash as bcrypt', async () => {
  const bcryptHash = await hashPassword(PASSWORD, { ...tinyArgon2, algorithm: 'bcrypt' })
  await withArgon2Loader(async () => {
    throw new Error('missing')
  }, async () => {
    const missing = await rejected(hashPassword(PASSWORD, tinyArgon2))
    assert.equal(missing.code, 'INVALID_CONFIG')
    assert.match(missing.message, new RegExp(ARGON2_PACKAGE.replace('/', '\\/')))
    assert.equal(await passwordsMatch(PASSWORD, bcryptHash, tinyArgon2), true)
    const refused = await rejected(passwordsMatch(PASSWORD, ARGON2_HASH, tinyArgon2))
    assert.equal(refused.code, 'INVALID_CONFIG')
    assert.match(refused.message, /@node-rs\/argon2/)
    assert.equal(await passwordsMatch(PASSWORD, '$argon2id$not-a-phc', { ...tinyArgon2, algorithm: 'bcrypt' }), false)
  })
})

test('production rejects an argon2id floor below 19 MiB and time 2', () => {
  assert.throws(
    () => createAuthvora(production({ passwordHash: 'argon2id', argon2: { memoryKib: 32, timeCost: 1 } })),
    (error: unknown) => error instanceof AuthvoraError && error.code === 'INVALID_CONFIG',
  )
  assert.throws(
    () => createAuthvora(production({ passwordHash: 'argon2id', argon2: { memoryKib: 19 * 1024, timeCost: 1 } })),
    (error: unknown) => error instanceof AuthvoraError && error.code === 'INVALID_CONFIG',
  )
  assert.throws(
    () => createAuthvora({ ...production(), passwordHash: 'scrypt' } as unknown as AuthvoraConfigInput),
    (error: unknown) => error instanceof AuthvoraError && error.code === 'INVALID_CONFIG' && /argon2id/.test(error.message),
  )
})

test('test mode accepts tiny argon2id parameters and doctor reports a missing module', async () => {
  const tiny = open({ passwordHash: 'argon2id', argon2: { memoryKib: 8, timeCost: 1, parallelism: 1 } })
  await tiny.close()
  await withArgon2Loader(async () => {
    throw new Error('missing')
  }, async () => {
    const auth = createAuthvora(production({ passwordHash: 'argon2id' }))
    try {
      const doctor = await auth.doctor()
      const check = doctor.checks.find((item) => item.id === 'password-hash')
      assert.equal(defined(check).ok, false)
      assert.equal(defined(check).code, 'PASSWORD_HASH_UNAVAILABLE')
      assert.match(defined(check).detail, /@node-rs\/argon2/)
    } finally {
      await auth.close()
    }
  })
})

test('an argon2id password longer than 72 bytes still logs in when bcrypt is selected', async () => {
  const password = `A${'a'.repeat(78)}1`
  assert.equal(Buffer.byteLength(password), 80)
  const { dir, databaseUrl } = fileDatabase()
  try {
    const argon = open({ storage: { databaseUrl }, passwordHash: 'argon2id', passwordPolicy: () => true })
    try {
      await argon.users.signup(signupInput('long@example.com', { password }))
    } finally {
      await argon.close()
    }
    const bcrypt = open({ storage: { databaseUrl } })
    try {
      const session = await bcrypt.users.login({ email: 'long@example.com', password })
      assert.equal(session.user.email, 'long@example.com')
    } finally {
      await bcrypt.close()
    }
    const db = new DatabaseSync(databaseUrl.slice('sqlite:'.length))
    try {
      const rows = db.prepare('SELECT password_hash, active FROM authvora_user_passwords').all() as Array<{ password_hash: string; active: number }>
      assert.equal(rows.length, 1)
      assert.match(present(defined(rows[0]).password_hash), /^\$argon2id\$/)
      assert.equal(defined(rows[0]).active, 1)
    } finally {
      db.close()
    }
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('a bcrypt hash still uses the 72 byte limit when argon2id is selected', async () => {
  const exact = `A${'a'.repeat(70)}1`
  assert.equal(Buffer.byteLength(exact), 72)
  const { dir, databaseUrl } = fileDatabase()
  try {
    const bcrypt = open({ storage: { databaseUrl }, passwordPolicy: () => true })
    try {
      await bcrypt.users.signup(signupInput('boundary@example.com', { password: exact }))
    } finally {
      await bcrypt.close()
    }
    const argon = open({ storage: { databaseUrl }, passwordHash: 'argon2id' })
    try {
      const prefixed = await rejected(argon.users.login({ email: 'boundary@example.com', password: `${exact}x` }))
      assert.equal(prefixed.code, 'INVALID_CREDENTIALS')
      const session = await argon.users.login({ email: 'boundary@example.com', password: exact })
      assert.equal(session.user.email, 'boundary@example.com')
    } finally {
      await argon.close()
    }
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('an argon2id hash below the configured memory is rehashed on login', async () => {
  const { dir, databaseUrl } = fileDatabase()
  try {
    const low = open({
      storage: { databaseUrl },
      passwordHash: 'argon2id',
      argon2: { memoryKib: 8, timeCost: 1, parallelism: 1 },
    })
    try {
      await low.users.signup(signupInput('low@example.com'))
    } finally {
      await low.close()
    }
    const higher = open({
      storage: { databaseUrl },
      passwordHash: 'argon2id',
      argon2: { memoryKib: 32, timeCost: 1, parallelism: 1 },
    })
    try {
      await higher.users.login({ email: 'low@example.com', password: PASSWORD })
      await higher.users.login({ email: 'low@example.com', password: PASSWORD })
    } finally {
      await higher.close()
    }
    const db = new DatabaseSync(databaseUrl.slice('sqlite:'.length))
    try {
      const rows = db.prepare('SELECT password_hash, active FROM authvora_user_passwords ORDER BY active DESC').all() as Array<{ password_hash: string; active: number }>
      assert.equal(rows.length, 2)
      assert.match(present(defined(rows[0]).password_hash), /\$argon2id\$v=\d+\$m=32,t=1,p=1\$/)
      assert.equal(defined(rows[0]).active, 1)
      assert.match(present(defined(rows[1]).password_hash), /\$argon2id\$v=\d+\$m=8,t=1,p=1\$/)
      assert.equal(defined(rows[1]).active, 0)
    } finally {
      db.close()
    }
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('production doctor accepts argon2id when the package is installed', async () => {
  const auth = createAuthvora(production({ passwordHash: 'argon2id' }))
  try {
    const report = await auth.doctor()
    const check = report.checks.find((item) => item.id === 'password-hash')
    assert.equal(defined(check).ok, true)
    assert.equal(defined(check).code, 'PASSWORD_HASH_OK')
    const config = defined(report.config)
    assert.equal(config.passwordHash, 'argon2id')
    assert.equal(config.argon2MemoryKib, 19 * 1024)
    assert.equal(config.argon2TimeCost, 2)
  } finally {
    await auth.close()
  }
})
