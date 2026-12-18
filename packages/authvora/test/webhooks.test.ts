import assert from 'node:assert/strict'
import { createHmac, randomUUID } from 'node:crypto'
import { spawn } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import { createAuthvoraHandler } from 'authvora/http'
import { createAuthvora, redactMessage, verifyWebhookSignature, AuthvoraError, type AuthvoraConfigInput, type AuthvoraEvent, type SignupInput } from 'authvora/server'
import { createdWebhook, rejected, type AuthHandler, requireRecord, defined } from './support.ts'

for (const key of Object.keys(process.env)) {
  if (/^AUTHVORA_(GOOGLE|FACEBOOK|GITHUB|APPLE|OAUTH|TOTP|WEBAUTHN|EMAIL_OTP|PUBLIC|LOG|MCP|WEBHOOK)_/.test(key)) delete process.env[key]
}

const SECRET = 'test-secret-test-secret-test-secret'
const STRONG = 'jwt-secret-with-enough-entropy-0001'
const KEY = 'webhook-encryption-key-with-entropy-01'
const PASSWORD = 'Password1'
const packageRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')

function open(overrides: Partial<AuthvoraConfigInput> = {}) {
  return createAuthvora({
    storage: { databaseUrl: 'sqlite::memory:' },
    features: ['webhooks'],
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
    webhooks: { encryptionKey: KEY, allowLoopback: true },
    ...overrides,
  } as AuthvoraConfigInput)
}

function signupInput(email = 'ada@example.com'): SignupInput {
  return { email, password: PASSWORD, acceptedTermsAndPrivacy: true }
}

function fileDatabase(): { dir: string; databaseUrl: string } {
  const dir = mkdtempSync(path.join(tmpdir(), 'authvora-wh-'))
  return { dir, databaseUrl: `sqlite:${path.join(dir, 'auth.sqlite')}` }
}

function withFile<T>(databaseUrl: string, fn: (db: DatabaseSync) => T): T {
  const db = new DatabaseSync(databaseUrl.slice('sqlite:'.length))
  try {
    return fn(db)
  } finally {
    db.close()
  }
}

function bearer(token: string): Record<string, string> {
  return { authorization: `Bearer ${token}` }
}

async function call(handler: AuthHandler, method: string, pathname: string, body?: unknown, headers: Record<string, string> = {}) {
  const response = await handler(
    new Request(`http://127.0.0.1${pathname}`, {
      method,
      headers: { 'content-type': 'application/json', ...headers },
      body: body === undefined ? undefined : JSON.stringify(body),
    }),
  )
  const text = await response.text()
  return { status: response.status, body: text ? JSON.parse(text) : null, headers: response.headers }
}

interface HookHit {
  body: string
  event: string | undefined
  timestamp: string | undefined
  signature: string | undefined
}

function headerValue(value: string | string[] | undefined): string | undefined {
  return Array.isArray(value) ? value[0] : value
}

function listen(handler: (index: number, body: string) => number): Promise<{
  server: ReturnType<typeof createServer>
  received: HookHit[]
  url: string
  close: () => Promise<void>
}> {
  const received: HookHit[] = []
  const server = createServer((req, res) => {
    let body = ''
    req.setEncoding('utf8')
    req.on('data', (chunk) => {
      body += chunk
    })
    req.on('end', () => {
      const status = handler(received.length, body)
      received.push({
        body,
        event: headerValue(req.headers['x-authvora-event']),
        timestamp: headerValue(req.headers['x-authvora-timestamp']),
        signature: headerValue(req.headers['x-authvora-signature']),
      })
      res.writeHead(status, { location: status >= 300 && status < 400 ? 'http://169.254.169.254/latest' : '' })
      res.end('ok')
    })
  })
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      const address = server.address()
      const port = address && typeof address === 'object' ? address.port : 0
      resolve({
        server,
        received,
        url: `http://127.0.0.1:${port}/hook`,
        close: () =>
          new Promise<void>((done) => {
            server.close(() => done())
          }),
      })
    })
  })
}


test('verifyWebhookSignature rejects a bad signature and a stale timestamp', () => {
  const secret = `awhsec_${'ab'.repeat(32)}`
  const body = '{"schemaVersion":1,"eventId":"evt","event":"user.created","timestamp":"2026-01-01T00:00:00.000Z","userId":"user"}'
  const timestamp = '1700000000'
  const signature = `sha256=${createHmac('sha256', secret).update(`${timestamp}.${body}`).digest('hex')}`
  assert.equal(verifyWebhookSignature({ secret, body, timestamp, signature, nowSeconds: 1700000000 }), true)
  assert.equal(verifyWebhookSignature({ secret, body, timestamp, signature, nowSeconds: 1700000300 }), true)
  assert.equal(verifyWebhookSignature({ secret, body, timestamp, signature, nowSeconds: 1699999700 }), true)
  assert.equal(verifyWebhookSignature({ secret, body, timestamp, signature, nowSeconds: 1700000301 }), false)
  assert.equal(verifyWebhookSignature({ secret, body, timestamp, signature: `${signature}00`, nowSeconds: 1700000000 }), false)
  assert.equal(verifyWebhookSignature({ secret: 'other-secret', body, timestamp, signature, nowSeconds: 1700000000 }), false)
  assert.equal(verifyWebhookSignature({ secret, body: `${body} `, timestamp, signature, nowSeconds: 1700000000 }), false)
  assert.equal(verifyWebhookSignature({ secret, body, timestamp: '', signature, nowSeconds: 1700000000 }), false)
  assert.equal(redactMessage(new Error(`leaked ${secret}`)), 'leaked awhsec_redacted')
})

test('webhook URLs reject link-local, metadata, and private addresses', async () => {
  const auth = open()
  try {
    const blocked = [
      'http://169.254.169.254/latest/meta-data',
      'https://169.254.169.254/latest/meta-data',
      'https://169.254.1.1/hook',
      'http://2852039166/latest',
      'https://[::ffff:169.254.169.254]/latest',
      'http://[fe80::1]/hook',
      'https://[fe80::1]/hook',
      'https://[fd00::1]/hook',
      'http://10.1.2.3/hook',
      'https://10.1.2.3/hook',
      'https://172.16.5.5/hook',
      'http://192.168.1.10/hook',
      'https://192.168.1.10/hook',
      'https://100.64.1.1/hook',
      'http://metadata.google.internal/computeMetadata/v1/',
      'http://user:pass@127.0.0.1/hook',
      'http://203.0.113.10/hook',
      'file:///tmp/hook',
    ]
    for (const url of blocked) {
      const error = await rejected(auth.webhooks.upsertEndpoint({ url }))
      assert.equal(error.code, 'WEBHOOK_URL_REJECTED', url)
    }
    const created = createdWebhook(await auth.webhooks.upsertEndpoint({ url: 'https://203.0.113.10/hook' }))
    assert.match(created.secret, /^awhsec_[0-9a-f]{64}$/)
    assert.equal(created.url, 'https://203.0.113.10/hook')
  } finally {
    await auth.close()
  }
})

test('loopback URLs require the allow flag', async () => {
  const closed = open({ webhooks: { encryptionKey: KEY, allowLoopback: false } })
  try {
    const error = await rejected(closed.webhooks.upsertEndpoint({ url: 'http://127.0.0.1:9/hook' }))
    assert.equal(error.code, 'WEBHOOK_URL_REJECTED')
    const octal = await rejected(closed.webhooks.upsertEndpoint({ url: 'http://0177.0.0.1/hook' }))
    assert.equal(octal.code, 'WEBHOOK_URL_REJECTED')
  } finally {
    await closed.close()
  }
})

test('a local catcher receives one signed event and a replay is not sent again', async () => {
  const seen: AuthvoraEvent[] = []
  const catcher = await listen(() => 200)
  const auth = open({
    hooks: {
      onEvent: (event) => {
        seen.push(event)
      },
    },
  })
  try {
    const endpoint = createdWebhook(await auth.webhooks.upsertEndpoint({ url: catcher.url, events: ['user.created'] }))
    await auth.users.signup(signupInput())
    const first = await auth.webhooks.deliverDue()
    assert.equal(first.delivered, 1)
    assert.equal(catcher.received.length, 1)
    const hit = catcher.received[0]
    assert.equal(hit.event, 'user.created')
    const payload = JSON.parse(hit.body)
    const schema = JSON.parse(readFileSync(new URL('../schemas/webhook-body.schema.json', import.meta.url), 'utf8'))
    for (const key of schema.required) assert.equal(typeof payload[key] === 'undefined', false, key)
    assert.equal(schema.properties.event.enum.includes(payload.event), true)
    assert.equal(payload.schemaVersion, 1)
    assert.equal(payload.event, 'user.created')
    assert.equal(typeof payload.eventId, 'string')
    assert.equal(payload.userId.length > 0, true)
    assert.equal(payload.email, 'ada@example.com')
    assert.equal(hit.body.includes(PASSWORD), false)
    assert.equal(hit.body.includes(endpoint.secret), false)
    assert.equal(
      verifyWebhookSignature({
        secret: endpoint.secret,
        body: hit.body,
        timestamp: hit.timestamp,
        signature: hit.signature,
      }),
      true,
    )
    assert.equal(
      verifyWebhookSignature({
        secret: endpoint.secret,
        body: hit.body,
        timestamp: hit.timestamp,
        signature: 'sha256=00',
      }),
      false,
    )
    const second = await auth.webhooks.deliverDue()
    assert.equal(second.delivered, 0)
    assert.equal(catcher.received.length, 1)
    assert.equal(seen.some((event) => event.event === 'webhook.delivered' && event.endpointId === endpoint.id), true)
    assert.equal(catcher.received.some((item) => item.event === 'webhook.delivered'), false)
    const listed = await auth.webhooks.listEndpoints()
    assert.equal(listed.endpoints[0].id, endpoint.id)
    assert.equal(JSON.stringify(listed).includes(endpoint.secret), false)
    assert.equal(JSON.stringify(listed).includes('secret'), false)
  } finally {
    await auth.close()
    await catcher.close()
  }
})

test('a failed delivery schedules nextAttemptAt and a later attempt can succeed', async () => {
  let now = Date.parse('2026-06-01T00:00:00.000Z')
  const catcher = await listen((count) => (count === 0 ? 500 : 200))
  const { dir, databaseUrl } = fileDatabase()
  const auth = open({
    storage: { databaseUrl },
    now: () => new Date(now),
  })
  try {
    const endpoint = createdWebhook(await auth.webhooks.upsertEndpoint({ url: catcher.url, events: ['user.created'] }))
    await auth.users.signup(signupInput())
    const failed = await auth.webhooks.deliverDue()
    assert.equal(failed.delivered, 0)
    assert.equal(failed.pending, 1)
    assert.equal(catcher.received.length, 1)
    const row = withFile(databaseUrl, (db) =>
      db.prepare('SELECT status, attempts, next_attempt_at, endpoint_id, event_id FROM authvora_webhook_deliveries').get(),
    )
    assert.equal(defined(row).status, 'pending')
    assert.equal(defined(row).attempts, 1)
    assert.equal(defined(row).next_attempt_at, '2026-06-01T00:00:02.000Z')
    assert.throws(
      () =>
        withFile(databaseUrl, (db) => {
          db.prepare(
            `INSERT INTO authvora_webhook_deliveries (
            id, endpoint_id, event_id, event, payload_json, status, attempts, next_attempt_at, created_at, updated_at
          ) VALUES (?, ?, ?, 'user.created', '{}', 'pending', 0, ?, ?, ?)`,
          ).run(randomUUID(), defined(row).endpoint_id, defined(row).event_id, defined(row).next_attempt_at, defined(row).next_attempt_at, defined(row).next_attempt_at)
        }),
      (error: unknown) => error instanceof Error && /unique/i.test(error.message),
    )
    const early = await auth.webhooks.deliverDue()
    assert.equal(early.delivered, 0)
    assert.equal(catcher.received.length, 1)
    now += 2000
    const sent = await auth.webhooks.deliverDue()
    assert.equal(sent.delivered, 1)
    assert.equal(catcher.received.length, 2)
    assert.equal(
      verifyWebhookSignature({
        secret: endpoint.secret,
        body: catcher.received[1].body,
        timestamp: catcher.received[1].timestamp,
        signature: catcher.received[1].signature,
        nowSeconds: Math.floor(now / 1000),
      }),
      true,
    )
  } finally {
    await auth.close()
    await catcher.close()
    rmSync(dir, { recursive: true, force: true })
  }
})

test('redirects are not followed and a client error is not retried', async () => {
  const redirect = await listen(() => 302)
  const missing = await listen(() => 400)
  const seen: string[] = []
  const auth = open({
    hooks: {
      onEvent: (event) => {
        seen.push(event.event)
      },
    },
  })
  try {
    createdWebhook(await auth.webhooks.upsertEndpoint({ url: redirect.url, events: ['user.created'] }))
    createdWebhook(await auth.webhooks.upsertEndpoint({ url: missing.url, events: ['session.created'] }))
    await auth.users.signup(signupInput())
    const report = await auth.webhooks.deliverDue()
    assert.equal(report.delivered, 0)
    assert.equal(report.failed, 1)
    assert.equal(report.pending, 1)
    assert.equal(redirect.received.length, 1)
    assert.equal(missing.received.length, 1)
    const again = await auth.webhooks.deliverDue()
    assert.equal(again.failed, 0)
    assert.equal(missing.received.length, 1)
    assert.equal(redirect.received.length, 1)
    assert.equal(seen.filter((event) => event === 'webhook.failed').length, 1)
    assert.equal(seen.includes('webhook.delivered'), false)
  } finally {
    await auth.close()
    await redirect.close()
    await missing.close()
  }
})

test('disabled endpoints and unknown filters stay quiet', async () => {
  const catcher = await listen(() => 200)
  const auth = open()
  try {
    const endpoint = createdWebhook(await auth.webhooks.upsertEndpoint({ url: catcher.url, enabled: false }))
    const bad = await rejected(auth.webhooks.upsertEndpoint({ url: catcher.url, events: ['webhook.delivered'] }))
    assert.equal(bad.code, 'INVALID_INPUT')
    const unknown = await rejected(auth.webhooks.upsertEndpoint({ url: catcher.url, events: ['nope'] }))
    assert.equal(unknown.code, 'INVALID_INPUT')
    const empty = await rejected(auth.webhooks.upsertEndpoint({ id: endpoint.id, url: undefined }))
    assert.equal(empty.code, 'INVALID_INPUT')
    await auth.users.signup(signupInput())
    const quiet = await auth.webhooks.deliverDue()
    assert.equal(quiet.delivered, 0)
    assert.equal(catcher.received.length, 0)
    const enabled = await auth.webhooks.upsertEndpoint({ id: endpoint.id, enabled: true, events: ['session.created'] })
    assert.equal('secret' in enabled, false)
    await auth.users.signup(signupInput('grace@example.com'))
    const sent = await auth.webhooks.deliverDue()
    assert.equal(sent.delivered, 1)
    assert.equal(catcher.received.length, 1)
    assert.equal(catcher.received[0].event, 'session.created')
    await auth.webhooks.deleteEndpoint(endpoint.id)
    await auth.users.signup(signupInput('bea@example.com'))
    const after = await auth.webhooks.deliverDue()
    assert.equal(after.delivered, 0)
    assert.equal(catcher.received.length, 1)
  } finally {
    await auth.close()
    await catcher.close()
  }
})

test('disabling an endpoint leaves the pending row unsent', async () => {
  const catcher = await listen(() => 200)
  const { dir, databaseUrl } = fileDatabase()
  const auth = open({ storage: { databaseUrl } })
  try {
    const endpoint = createdWebhook(await auth.webhooks.upsertEndpoint({ url: catcher.url, events: ['user.created'] }))
    await auth.users.signup(signupInput())
    const before = withFile(databaseUrl, (db) =>
      db.prepare('SELECT status, attempts, next_attempt_at FROM authvora_webhook_deliveries').get(),
    )
    await auth.webhooks.upsertEndpoint({ id: endpoint.id, enabled: false })
    const quiet = await auth.webhooks.deliverDue()
    assert.equal(quiet.delivered, 0)
    assert.equal(quiet.failed, 0)
    assert.equal(catcher.received.length, 0)
    const after = withFile(databaseUrl, (db) =>
      db.prepare('SELECT status, attempts, next_attempt_at FROM authvora_webhook_deliveries').get(),
    )
    assert.equal(defined(after).status, 'pending')
    assert.equal(defined(after).attempts, 0)
    assert.equal(defined(after).next_attempt_at, defined(before).next_attempt_at)
  } finally {
    await auth.close()
    await catcher.close()
    rmSync(dir, { recursive: true, force: true })
  }
})

test('http routes require the feature and a platform admin', async () => {
  const off = open({ features: [] })
  try {
    const handler = createAuthvoraHandler({ authvora: off })
    const hidden = await call(handler, 'POST', '/v1/webhooks/endpoints', { url: 'https://203.0.113.10/hook' })
    assert.equal(hidden.status, 404)
    assert.equal(hidden.body.code, 'FEATURE_DISABLED')
    const hiddenDeliver = await call(handler, 'POST', '/v1/webhooks/deliver', {})
    assert.equal(hiddenDeliver.status, 404)
    assert.equal(hiddenDeliver.body.code, 'FEATURE_DISABLED')
    const signup = await off.users.signup(signupInput())
    assert.equal(signup.user.email, 'ada@example.com')
  } finally {
    await off.close()
  }

  const cookie = open({ authMode: 'cookie' })
  try {
    const handler = createAuthvoraHandler({ authvora: cookie })
    const denied = await call(handler, 'POST', '/v1/webhooks/endpoints', { url: 'https://203.0.113.10/hook' })
    assert.equal(denied.status, 403)
    assert.equal(denied.body.code, 'CSRF_FAILED')
    const deniedDeliver = await call(handler, 'POST', '/v1/webhooks/deliver', {})
    assert.equal(deniedDeliver.status, 403)
    assert.equal(deniedDeliver.body.code, 'CSRF_FAILED')
  } finally {
    await cookie.close()
  }

  const { dir, databaseUrl } = fileDatabase()
  const first = open({ storage: { databaseUrl } })
  const ada = await first.users.signup(signupInput())
  const grace = await first.users.signup(signupInput('grace@example.com'))
  await first.close()
  withFile(databaseUrl, (db) => {
    db.prepare('UPDATE authvora_users SET is_admin = 1 WHERE email = ?').run('ada@example.com')
  })
  const auth = open({ storage: { databaseUrl } })
  const handler = createAuthvoraHandler({ authvora: auth })
  try {
    const missing = await call(handler, 'GET', '/v1/webhooks/endpoints')
    assert.equal(missing.status, 401)
    const forbidden = await call(handler, 'POST', '/v1/webhooks/endpoints', { url: 'https://203.0.113.10/hook' }, bearer(grace.accessToken))
    assert.equal(forbidden.status, 403)
    assert.equal(forbidden.body.code, 'ADMIN_REQUIRED')
    const forbiddenDeliver = await call(handler, 'POST', '/v1/webhooks/deliver', {}, bearer(grace.accessToken))
    assert.equal(forbiddenDeliver.status, 403)
    assert.equal(forbiddenDeliver.body.code, 'ADMIN_REQUIRED')
    const drained = await call(handler, 'POST', '/v1/webhooks/deliver', {}, bearer(ada.accessToken))
    assert.equal(drained.status, 200)
    assert.deepEqual(drained.body, { delivered: 0, failed: 0, pending: 0 })
    const created = await call(handler, 'POST', '/v1/webhooks/endpoints', { url: 'https://203.0.113.10/hook', events: ['user.created'] }, bearer(ada.accessToken))
    assert.equal(created.status, 201)
    assert.match(created.body.secret, /^awhsec_[0-9a-f]{64}$/)
    const listed = await call(handler, 'GET', '/v1/webhooks/endpoints', undefined, bearer(ada.accessToken))
    assert.equal(listed.status, 200)
    assert.equal(listed.body.endpoints.length, 1)
    assert.equal(JSON.stringify(listed.body).includes(created.body.secret), false)
    const patched = await call(handler, 'PATCH', `/v1/webhooks/endpoints/${created.body.id}`, { enabled: false }, bearer(ada.accessToken))
    assert.equal(patched.status, 200)
    assert.equal(patched.body.enabled, false)
    assert.equal(patched.body.secret, undefined)
    const removed = await call(handler, 'DELETE', `/v1/webhooks/endpoints/${created.body.id}`, undefined, bearer(ada.accessToken))
    assert.equal(removed.status, 200)
    const gone = await call(handler, 'DELETE', `/v1/webhooks/endpoints/${created.body.id}`, undefined, bearer(ada.accessToken))
    assert.equal(gone.status, 404)
    assert.equal(gone.body.code, 'WEBHOOK_NOT_FOUND')
  } finally {
    await auth.close()
    rmSync(dir, { recursive: true, force: true })
  }
})

test('doctor requires a webhook encryption key outside test mode', async () => {
  const nokey = open({ webhooks: { allowLoopback: true } })
  try {
    const error = await rejected(nokey.webhooks.upsertEndpoint({ url: 'https://203.0.113.10/hook' }))
    assert.equal(error.code, 'WEBHOOK_KEY_MISSING')
  } finally {
    await nokey.close()
  }

  const missing = open({
    mode: 'production',
    bcryptCost: 12,
    jwtSecret: STRONG,
    webhooks: { allowLoopback: false },
  })
  try {
    const report = await missing.doctor()
    assert.equal(report.ok, false)
    assert.equal(report.checks.some((check) => check.code === 'WEBHOOK_KEY_MISSING' && check.severity === 'error'), true)
    assert.equal(JSON.stringify(report).includes(KEY), false)
  } finally {
    await missing.close()
  }

  const development = open({
    mode: 'development',
    bcryptCost: 12,
    jwtSecret: STRONG,
    webhooks: { encryptionKey: 'short' },
  })
  try {
    const report = await development.doctor()
    assert.equal(report.ok, true)
    assert.ok(report.warnings.includes('WEBHOOK_KEY_WEAK'))
    assert.equal(requireRecord(report.config).hasWebhookEncryptionKey, true)
    assert.equal(JSON.stringify(report.config).includes('short'), false)
  } finally {
    await development.close()
  }

  const ready = open({
    mode: 'production',
    bcryptCost: 12,
    jwtSecret: STRONG,
    webhooks: { encryptionKey: KEY, allowLoopback: false },
  })
  try {
    const report = await ready.doctor()
    assert.equal(report.ok, true)
    assert.equal(report.checks.some((check) => check.code === 'WEBHOOK_KEY_OK'), true)
    assert.equal(requireRecord(report.config).hasWebhookEncryptionKey, true)
    assert.equal(JSON.stringify(report).includes(KEY), false)
  } finally {
    await ready.close()
  }

  assert.throws(
    () =>
      open({
        mode: 'production',
        bcryptCost: 12,
        jwtSecret: STRONG,
        webhooks: { encryptionKey: KEY, allowLoopback: true },
      }),
    (error: unknown) => error instanceof AuthvoraError && error.code === 'INVALID_CONFIG',
  )
})

function runCli(args: string[], env: NodeJS.ProcessEnv): Promise<{ status: number | null; stdout: string; stderr: string }> {
  const child = spawn(process.execPath, ['bin/authvora.js', ...args], { cwd: packageRoot, env })
  let stdout = ''
  let stderr = ''
  child.stdout.setEncoding('utf8')
  child.stderr.setEncoding('utf8')
  child.stdout.on('data', (chunk) => {
    stdout += chunk
  })
  child.stderr.on('data', (chunk) => {
    stderr += chunk
  })
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      child.kill()
      reject(new Error(`cli timeout\n${stdout}\n${stderr}`))
    }, 8000)
    child.on('error', (error) => {
      clearTimeout(timer)
      reject(error)
    })
    child.on('close', (status) => {
      clearTimeout(timer)
      resolve({ status, stdout, stderr })
    })
  })
}

test('autoDeliver and the deliver command post the signed body', async () => {
  const catcher = await listen(() => 200)
  const cliCatcher = await listen(() => 200)
  const { dir, databaseUrl } = fileDatabase()
  try {
    const auth = open({
      storage: { databaseUrl },
      webhooks: { encryptionKey: KEY, allowLoopback: true, autoDeliver: true, pollIntervalMs: 200 },
    })
    try {
      const endpoint = createdWebhook(await auth.webhooks.upsertEndpoint({ url: catcher.url, events: ['user.created'] }))
      await auth.users.signup(signupInput())
      const start = Date.now()
      while (catcher.received.length === 0 && Date.now() - start < 3000) {
        await new Promise<void>((resolve) => setTimeout(resolve, 40))
      }
      assert.equal(catcher.received.length, 1)
      assert.equal(
        verifyWebhookSignature({
          secret: endpoint.secret,
          body: catcher.received[0].body,
          timestamp: catcher.received[0].timestamp,
          signature: catcher.received[0].signature,
        }),
        true,
      )
    } finally {
      await auth.close()
    }

    const cli = open({ storage: { databaseUrl } })
    try {
      await cli.webhooks.upsertEndpoint({ url: cliCatcher.url, events: ['user.updated'] })
      const ada = await cli.users.signup(signupInput('cli@example.com'))
      await cli.users.updateProfile(ada.user.id, { firstName: 'Ada' })
    } finally {
      await cli.close()
    }
    const env = { ...process.env }
    delete env.AUTHVORA_SQLITE
    env.AUTHVORA_DATABASE_URL = databaseUrl
    env.AUTHVORA_FEATURES = 'webhooks'
    env.AUTHVORA_MODE = 'test'
    env.AUTHVORA_LOGIN_METHODS = 'password'
    env.AUTHVORA_WEBHOOK_ENCRYPTION_KEY = KEY
    env.AUTHVORA_WEBHOOKS_ALLOW_LOOPBACK = 'true'
    env.AUTHVORA_JWT_SECRET = SECRET
    const result = await runCli(['webhooks', 'deliver'], env)
    assert.equal(result.status, 0, result.stdout + result.stderr)
    const report = JSON.parse(result.stdout)
    assert.equal(report.delivered >= 1, true)
    assert.equal(cliCatcher.received.some((item) => item.event === 'user.updated'), true)
  } finally {
    await cliCatcher.close()
    await catcher.close()
    rmSync(dir, { recursive: true, force: true })
  }
})

test('webhook body schema requires the signed envelope', () => {
  const schema = JSON.parse(readFileSync(new URL('../schemas/webhook-body.schema.json', import.meta.url), 'utf8'))
  assert.deepEqual(schema.required, ['schemaVersion', 'eventId', 'event', 'timestamp', 'userId'])
  assert.equal(schema.properties.schemaVersion.const, 1)
  assert.equal(schema.properties.event.enum.includes('user.created'), true)
  assert.equal(schema.properties.event.enum.includes('webhook.delivered'), false)
  assert.equal(schema.properties.event.enum.includes('webhook.failed'), false)
})

