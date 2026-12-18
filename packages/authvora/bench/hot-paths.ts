import os from 'node:os'
import { performance } from 'node:perf_hooks'
import { AuthvoraError, createAuthvora, type IssuedSession } from 'authvora/server'
import { assertBenchShape, benchConfig, hideAuthvoraEnv, BENCH_BCRYPT_COST } from './config.ts'
import { summarize, type BenchSummary } from './stats.ts'

const PASSWORD = 'Password1'
const SIGNUP_SAMPLES = 20
const LOGIN_SAMPLES = 40
const REFRESH_SAMPLES = 40
const VERIFY_SAMPLES = 200
const PARALLEL_LOGINS = 4
const PARALLEL_BATCHES = 3

interface Scenario {
  name: string
  summary: BenchSummary
}

async function elapsed(run: () => Promise<void>): Promise<number> {
  const start = performance.now()
  await run()
  const sample = performance.now() - start
  if (!Number.isFinite(sample)) throw new Error('benchmark sample is non-finite')
  return sample
}

async function expectInvalidCredentials(run: () => Promise<unknown>): Promise<void> {
  try {
    await run()
  } catch (error) {
    if (error instanceof AuthvoraError && error.code === 'INVALID_CREDENTIALS') return
    throw error
  }
  throw new Error('unknown-email login succeeded')
}

function cell(value: number, digits: number): string {
  if (!Number.isFinite(value)) return 'inf'
  return value.toFixed(digits)
}

function printTable(rows: Scenario[]): void {
  const header = ['scenario', 'n', 'p50 ms', 'p95 ms', 'p99 ms', 'ops/sec']
  const body = rows.map((row) => [
    row.name,
    String(row.summary.count),
    cell(row.summary.p50, 2),
    cell(row.summary.p95, 2),
    cell(row.summary.p99, 2),
    cell(row.summary.opsPerSec, row.summary.opsPerSec >= 100 ? 0 : 2),
  ])
  const widths = header.map((label, index) => Math.max(label.length, ...body.map((line) => line[index]?.length ?? 0)))
  const format = (line: string[]) => line.map((value, index) => value.padEnd(widths[index] ?? 0)).join('  ')
  console.log(format(header))
  console.log(widths.map((width) => '-'.repeat(width)).join('  '))
  for (const line of body) console.log(format(line))
}

async function main(): Promise<void> {
  const restore = hideAuthvoraEnv()
  try {
    const auth = await createAuthvora(benchConfig())
    try {
      const doctor = await auth.doctor()
      assertBenchShape(doctor.config)
      const cpu = os.cpus()[0]?.model ?? 'unknown'
      console.log(`node ${process.version}`)
      console.log(`cpu ${cpu} (${os.cpus().length} cores)`)
      console.log(`sqlite ${doctor.sqliteImplementation ?? 'unknown'}`)
      console.log(`bcrypt cost ${BENCH_BCRYPT_COST}`)
      console.log('mode production')
      console.log('database sqlite::memory:')
      console.log('')

      const knownEmail = 'bench-known@example.com'
      await auth.users.signup({ email: knownEmail, password: PASSWORD, acceptedTermsAndPrivacy: true })
      const warmed = await auth.users.login({ email: knownEmail, password: PASSWORD })
      await auth.sessions.refresh(warmed.refreshToken)
      await auth.sessions.verifyAccess(warmed.accessToken)

      const scenarios: Scenario[] = []

      const signups: number[] = []
      for (let index = 0; index < SIGNUP_SAMPLES; index += 1) {
        const email = `bench-signup-${index}@example.com`
        signups.push(
          await elapsed(() => auth.users.signup({ email, password: PASSWORD, acceptedTermsAndPrivacy: true }).then(() => undefined)),
        )
      }
      scenarios.push({ name: 'signup', summary: summarize(signups) })

      const hits: number[] = []
      for (let index = 0; index < LOGIN_SAMPLES; index += 1) {
        hits.push(await elapsed(() => auth.users.login({ email: knownEmail, password: PASSWORD }).then(() => undefined)))
      }
      scenarios.push({ name: 'login hit', summary: summarize(hits) })

      const misses: number[] = []
      for (let index = 0; index < LOGIN_SAMPLES; index += 1) {
        const email = `missing-${index}@example.com`
        misses.push(await elapsed(() => expectInvalidCredentials(() => auth.users.login({ email, password: PASSWORD }))))
      }
      scenarios.push({ name: 'login miss', summary: summarize(misses) })

      let session: IssuedSession = await auth.users.login({ email: knownEmail, password: PASSWORD })
      const refreshes: number[] = []
      for (let index = 0; index < REFRESH_SAMPLES; index += 1) {
        const current = session
        refreshes.push(
          await elapsed(async () => {
            session = await auth.sessions.refresh(current.refreshToken)
          }),
        )
      }
      scenarios.push({ name: 'refresh', summary: summarize(refreshes) })

      const accessToken = session.accessToken
      const verifies: number[] = []
      for (let index = 0; index < VERIFY_SAMPLES; index += 1) {
        verifies.push(await elapsed(() => auth.sessions.verifyAccess(accessToken).then(() => undefined)))
      }
      scenarios.push({ name: 'verifyAccess', summary: summarize(verifies) })

      const parallel: number[] = []
      for (let batch = 0; batch < PARALLEL_BATCHES; batch += 1) {
        parallel.push(
          await elapsed(async () => {
            await Promise.all(
              Array.from({ length: PARALLEL_LOGINS }, () => auth.users.login({ email: knownEmail, password: PASSWORD })),
            )
          }),
        )
      }
      const parallelSummary = summarize(parallel)
      scenarios.push({
        name: `login parallel x${PARALLEL_LOGINS}`,
        summary: {
          ...parallelSummary,
          opsPerSec: parallelSummary.opsPerSec * PARALLEL_LOGINS,
        },
      })

      printTable(scenarios)
      console.log('')
      console.log(
        'login parallel x4 is four logins in one process. bcryptjs runs one compare at a time, so that row stays near the sequential login rate.',
      )
    } finally {
      await auth.close()
    }
  } finally {
    restore()
  }
}

await main()
