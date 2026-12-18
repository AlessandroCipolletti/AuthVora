import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import path from 'node:path'
import { AuthvoraError } from '../errors.js'
import { resolveConfiguredFeatures } from '../features/configured.js'

export type AppFramework = 'nest' | 'next' | 'express' | 'fastify' | 'hono' | 'node'
export type PackageManager = 'pnpm' | 'yarn' | 'npm'
export type InitRecipe = 'node' | 'express' | 'nest' | 'next'

const RECIPES: readonly InitRecipe[] = ['node', 'express', 'nest', 'next']

export interface InspectReport {
  cwd: string
  packageManager: PackageManager | null
  framework: AppFramework | null
  hasAuthvora: boolean
  hasPayvora: boolean
  hasFilevora: boolean
  envFile: boolean
  envExample: boolean
  databaseUrlSet: boolean
  packageJson: 'missing' | 'ok' | 'unreadable'
  next: string[]
}

export interface InitPlan {
  dryRun: boolean
  recipe: InitRecipe | AppFramework
  features: string
  inspection: InspectReport
  files: string[]
  manualSteps: string[]
  wrote?: string[]
  skipped?: string[]
}

interface PlannedFile {
  path: string
  contents: string
}

export function inspectCommand(cwd = process.cwd(), env: NodeJS.ProcessEnv = process.env): InspectReport {
  const root = path.resolve(cwd)
  const packagePath = path.join(root, 'package.json')
  const envFile = existsSync(path.join(root, '.env'))
  const envExample = existsSync(path.join(root, '.env.authvora.example'))
  const databaseUrlSet = Boolean(env.AUTHVORA_DATABASE_URL?.trim()) || envFileContains(path.join(root, '.env'), 'AUTHVORA_DATABASE_URL')
  const packageManager = detectPackageManager(root)
  if (!existsSync(packagePath)) {
    return {
      cwd: root,
      packageManager,
      framework: null,
      hasAuthvora: false,
      hasPayvora: false,
      hasFilevora: false,
      envFile,
      envExample,
      databaseUrlSet,
      packageJson: 'missing',
      next: nextSteps(packageManager, false),
    }
  }
  let pkg: { dependencies?: Record<string, string>; devDependencies?: Record<string, string>; packageManager?: string }
  try {
    pkg = JSON.parse(readFileSync(packagePath, 'utf8')) as typeof pkg
  } catch {
    return {
      cwd: root,
      packageManager,
      framework: null,
      hasAuthvora: false,
      hasPayvora: false,
      hasFilevora: false,
      envFile,
      envExample,
      databaseUrlSet,
      packageJson: 'unreadable',
      next: nextSteps(packageManager, false),
    }
  }
  const deps = { ...pkg.dependencies, ...pkg.devDependencies }
  const framework = detectFramework(deps)
  const hasAuthvora = Boolean(deps.authvora)
  return {
    cwd: root,
    packageManager: packageManager ?? managerFromPackage(pkg.packageManager),
    framework,
    hasAuthvora,
    hasPayvora: Boolean(deps.payvora),
    hasFilevora: Boolean(deps.filevora),
    envFile,
    envExample,
    databaseUrlSet,
    packageJson: 'ok',
    next: nextSteps(packageManager ?? managerFromPackage(pkg.packageManager), hasAuthvora),
  }
}

export function initCommand(options: {
  cwd?: string
  env?: NodeJS.ProcessEnv
  apply?: boolean
  force?: boolean
  recipe?: string
  features?: string
}): InitPlan {
  const env = options.env ?? process.env
  const cwd = path.resolve(options.cwd ?? process.cwd())
  const inspection = inspectCommand(cwd, env)
  const recipe = resolveRecipe(options.recipe, inspection.framework)
  const features = selectedFeatures(options.features)
  const files: PlannedFile[] = [
    { path: 'authvora.host.example.ts', contents: hostExample(recipe) },
    { path: '.env.authvora.example', contents: envExample(features) },
    { path: 'README.authvora.md', contents: README_POINTER },
  ]
  const plan: InitPlan = {
    dryRun: options.apply !== true,
    recipe,
    features: features || 'core',
    inspection,
    files: files.map((file) => file.path),
    manualSteps: [
      'Set AUTHVORA_DATABASE_URL',
      'Replace the sample AUTHVORA_JWT_SECRET. Doctor treats that sample as a weak secret',
      'Pass sendMail from the host when email verification, password reset, email change, or email OTP is enabled',
      'Run authvora migrate',
      'Run authvora doctor --json',
      'Do not set AUTHVORA_SKIP_EMAIL_VERIFICATION or AUTHVORA_LOG_AUTH_EMAILS_TO_CONSOLE in production',
    ],
  }
  if (options.apply !== true) return plan
  const wrote: string[] = []
  const skipped: string[] = []
  mkdirSync(cwd, { recursive: true })
  for (const file of files) {
    const target = path.join(cwd, file.path)
    if (existsSync(target) && !options.force) {
      skipped.push(file.path)
      continue
    }
    writeFileSync(target, file.contents)
    wrote.push(file.path)
  }
  return { ...plan, dryRun: false, wrote, skipped }
}

function selectedFeatures(features: string | undefined): string {
  if (features === undefined || features.trim() === '') return ''
  return resolveConfiguredFeatures({ features, featureEnv: null }).join(',')
}

function resolveRecipe(recipe: string | undefined, detected: AppFramework | null): InitRecipe | AppFramework {
  if (recipe === undefined) {
    if (detected === 'nest' || detected === 'next' || detected === 'express' || detected === 'fastify' || detected === 'hono') return detected
    return 'node'
  }
  if ((RECIPES as readonly string[]).includes(recipe)) return recipe as InitRecipe
  throw new AuthvoraError('INVALID_INPUT', 'authvora init --recipe must be node, express, nest, or next.')
}

function detectFramework(deps: Record<string, string>): AppFramework {
  if (deps['@nestjs/common'] || deps['@nestjs/core']) return 'nest'
  if (deps.next) return 'next'
  if (deps.express) return 'express'
  if (deps.fastify) return 'fastify'
  if (deps.hono) return 'hono'
  return 'node'
}

function detectPackageManager(cwd: string): PackageManager | null {
  if (existsSync(path.join(cwd, 'pnpm-lock.yaml'))) return 'pnpm'
  if (existsSync(path.join(cwd, 'yarn.lock'))) return 'yarn'
  if (existsSync(path.join(cwd, 'package-lock.json'))) return 'npm'
  return null
}

function managerFromPackage(declared: string | undefined): PackageManager | null {
  if (!declared) return null
  if (declared.startsWith('pnpm')) return 'pnpm'
  if (declared.startsWith('yarn')) return 'yarn'
  if (declared.startsWith('npm')) return 'npm'
  return null
}

function nextSteps(manager: PackageManager | null, hasAuthvora: boolean): string[] {
  const add = `${manager ?? 'pnpm'} add authvora`
  return [...(hasAuthvora ? [] : [add]), 'authvora init --dry-run', 'authvora migrate', 'authvora doctor --json']
}

function envFileContains(file: string, key: string): boolean {
  if (!existsSync(file)) return false
  return readFileSync(file, 'utf8').split('\n').some((line) => {
    const trimmed = line.trim()
    return trimmed.startsWith(`${key}=`) && !trimmed.startsWith('#')
  })
}

function envExample(features: string): string {
  return `AUTHVORA_DATABASE_URL=postgres://authvora:authvora@127.0.0.1:5432/authvora
AUTHVORA_JWT_SECRET=replace-with-at-least-32-random-characters
AUTHVORA_FEATURES=${features}
AUTHVORA_LOGIN_METHODS=password
AUTHVORA_AUTH_MODE=bearer
AUTHVORA_MODE=development
`
}

const README_POINTER = `# AuthVora in this app

Start at docs/agents/host-integration.md in the AuthVora repository, then llms.txt.

1. Copy \`.env.authvora.example\` and set \`AUTHVORA_DATABASE_URL\` and \`AUTHVORA_JWT_SECRET\`. The sample secret is weak. Doctor rejects it in production until you replace it.
2. Mount \`authvora.host.example.ts\`, or copy a mount from the AuthVora examples: \`examples/node-sqlite\`, \`examples/express-minimal\`, \`examples/nestjs-minimal\`, \`examples/next-app-router\`.
3. Run \`authvora migrate\`.
4. Run \`authvora doctor --json\` before serving traffic.

AuthVora, Payvora, and Filevora are separate packages. They can share a database URL because their tables use different prefixes. Pass \`sendMail\` from the host when email verification, password reset, email change, or email OTP is enabled. Browser hosts use \`authMode: 'cookie'\` and send \`X-Authvora-CSRF\`.
`

function hostExample(framework: InitRecipe | AppFramework): string {
  const mount = framework === 'next'
    ? 'Next.js App Router: export GET, POST, PATCH, PUT, and DELETE from app/auth/[[...path]]/route.ts and return handler(request).'
    : framework === 'nest'
      ? 'Nest: copy the raw Node request into a Web Request inside a controller method, then return handler(request).'
      : framework === 'express'
        ? 'Express: convert the Node request into a Web Request and send the Web Response from middleware.'
        : framework === 'fastify'
          ? 'Fastify: pass a Web Request to handler from a route.'
          : framework === 'hono'
            ? 'Hono: return handler(c.req.raw) from a route.'
            : 'node:http: convert the Node request into a Web Request and write the Web Response.'
  return `import { createAuthvora } from 'authvora/server'
import { createAuthvoraHandler } from 'authvora/http'

// ${mount}
// Run authvora migrate before the first signup. autoMigrate stays false.
// Pass sendMail when email verification, password reset, email change, or email OTP is enabled.
// Browser hosts should set authMode to cookie and send X-Authvora-CSRF.
// Do not import Payvora or Filevora here. Mount those SDKs on their own routes.

const databaseUrl = process.env.AUTHVORA_DATABASE_URL
if (!databaseUrl) throw new Error('AUTHVORA_DATABASE_URL is required.')

const authvora = createAuthvora({
  storage: { databaseUrl },
  jwtSecret: process.env.AUTHVORA_JWT_SECRET,
  features: process.env.AUTHVORA_FEATURES,
  featureEnv: null,
  autoMigrate: false,
})

await authvora.migrate()

export const handler = createAuthvoraHandler({ authvora })
`
}
