import { existsSync, readFileSync } from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')

const agentDocs = [
  'docs/agents/host-integration.md',
  'docs/agents/email-verification.md',
  'docs/agents/password-reset.md',
  'docs/agents/email-change.md',
  'docs/agents/oauth.md',
  'docs/agents/login-methods.md',
  'docs/agents/passkeys.md',
  'docs/agents/totp.md',
  'docs/agents/email-otp.md',
  'docs/agents/tenancy.md',
  'docs/agents/tenant-api-keys.md',
  'docs/agents/account-lifecycle.md',
  'docs/agents/admin-users.md',
  'docs/agents/login-abuse.md',
  'docs/agents/mcp.md',
  'docs/agents/webhooks.md',
  'docs/agents/import.md',
  'docs/agents/auth-modes.md',
  'docs/agents/decision-guide.md',
  'docs/agents/security.md',
  'docs/agents/install.md',
  'docs/agents/init.md',
  'docs/agents/testing.md',
  'docs/agents/doctor.md',
  'docs/agents/coexistence-payvora.md',
  'docs/agents/coexistence-filevora.md',
  'docs/guides/import-existing-users.md',
  'docs/limitations.md',
  'docs/stability.md',
  'docs/performance.md',
  'docs/releasing.md',
  'docs/reference/sdk-api.md',
  'docs/reference/rest-api.md',
  'docs/reference/errors.md',
  'docs/reference/events.md',
  'docs/reference/cli.md',
  'docs/reference/adapter-contracts.md',
  'llms-full.txt',
  'SECURITY.md',
  'skills/authvora/SKILL.md',
]

function readJson(rel) {
  return JSON.parse(readFileSync(path.join(root, rel), 'utf8'))
}

function canon(value) {
  if (Array.isArray(value)) return `[${value.map((item) => canon(item)).join(',')}]`
  if (value && typeof value === 'object') {
    return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${canon(value[key])}`).join(',')}}`
  }
  return JSON.stringify(value)
}

const failures = []

function fail(message) {
  failures.push(message)
}

const packageManifest = readJson('packages/authvora/capabilities.json')
const agentManifest = readJson('docs/agents/capabilities.json')
const allowlist = readJson('scripts/capabilities-allowlist.json')

if (canon(packageManifest) !== canon(agentManifest)) {
  fail('packages/authvora/capabilities.json and docs/agents/capabilities.json differ')
}

const tested = new Map()
for (const feature of packageManifest.features ?? []) {
  if (feature.status !== 'tested') continue
  tested.set(feature.id, feature.tests)
  const expected = allowlist[feature.id]
  if (!expected) fail(`${feature.id} is tested without an allowlist entry`)
  else if (JSON.stringify(feature.tests) !== JSON.stringify(expected)) {
    fail(`${feature.id} tests ${JSON.stringify(feature.tests)} do not match ${JSON.stringify(expected)}`)
  }
  for (const file of feature.tests ?? []) {
    if (!existsSync(path.join(root, 'packages/authvora/test', file))) fail(`missing test file ${file} for ${feature.id}`)
  }
}

for (const id of Object.keys(allowlist)) {
  if (!tested.has(id)) fail(`${id} is allowlisted but not tested`)
}

const llms = readFileSync(path.join(root, 'llms.txt'), 'utf8')
const skill = readFileSync(path.join(root, 'skills/authvora/SKILL.md'), 'utf8')
const decision = readFileSync(path.join(root, 'docs/agents/decision-guide.md'), 'utf8')

for (const rel of agentDocs) {
  if (!existsSync(path.join(root, rel))) fail(`missing ${rel}`)
  if (rel !== 'skills/authvora/SKILL.md' && rel !== 'SECURITY.md' && rel !== 'llms-full.txt' && !llms.includes(rel)) {
    fail(`llms.txt does not link ${rel}`)
  }
}
if (!llms.includes('llms-full.txt')) fail('llms.txt does not link llms-full.txt')
if (!llms.includes('SECURITY.md')) fail('llms.txt does not link SECURITY.md')
if (!llms.includes('skills/authvora/SKILL.md')) fail('llms.txt does not link the skill')

if (!skill.includes('## Stop conditions')) fail('skill is missing stop conditions')
if (!skill.includes('Reimplementing the MCP OAuth authorization server')) {
  fail('skill does not stop agents from reimplementing the MCP authorization server')
}
for (const id of Object.keys(allowlist)) {
  if (!skill.includes(id)) fail(`skill is missing ${id}`)
}

for (const phrase of ['login-methods', 'MFA', 'tenancy', 'mcp-oauth', 'webhooks', 'Payvora']) {
  if (!decision.includes(phrase)) fail(`decision guide is missing ${phrase}`)
}

const stopStart = skill.indexOf('## Stop conditions')
const stopEnd = skill.indexOf('## Which feature')
const stop = stopStart >= 0 && stopEnd > stopStart ? skill.slice(stopStart, stopEnd) : ''
if (!stop.includes('webhook signing')) {
  fail('skill stop conditions do not stop agents from reimplementing webhook signing')
}

const registry = readFileSync(path.join(root, 'packages/authvora/src/features/registry.ts'), 'utf8')
const errorsSource = readFileSync(path.join(root, 'packages/authvora/src/errors.ts'), 'utf8')
const rest = readFileSync(path.join(root, 'docs/reference/rest-api.md'), 'utf8')
const eventsDoc = readFileSync(path.join(root, 'docs/reference/events.md'), 'utf8')
const errorsDoc = readFileSync(path.join(root, 'docs/reference/errors.md'), 'utf8')
const sdk = readFileSync(path.join(root, 'docs/reference/sdk-api.md'), 'utf8')

const oauthFn = registry.match(/function oauthRoutes\(provider: string\): string\[\] \{([\s\S]*?)\n\}/)
if (!oauthFn) fail('oauthRoutes is missing from the registry')
const oauthTemplates = oauthFn ? [...oauthFn[1].matchAll(/`([^`]+)`/g)].map((match) => match[1]) : []
const oauthProviders = [...registry.matchAll(/oauthRoutes\('([^']+)'\)/g)].map((match) => match[1])
const oauthRoutes = oauthProviders.flatMap((provider) => oauthTemplates.map((template) => template.replaceAll('${provider}', provider)))
const listedRoutes = [...registry.matchAll(/routes:\s*\[([\s\S]*?)\]/g)].flatMap((match) => (
  [...match[1].matchAll(/'((?:GET|POST|PATCH|DELETE) [^']+)'/g)].map((item) => item[1])
))
for (const route of new Set([...listedRoutes, ...oauthRoutes])) {
  const routePath = route.slice(route.indexOf(' ') + 1)
  const generic = routePath.replace(/\/oauth\/(?:google|facebook|github|apple)(?=\/|$)/, '/oauth/:provider')
  if (!rest.includes(routePath) && !rest.includes(generic)) fail(`rest-api.md is missing ${route}`)
}

const listedEvents = [...registry.matchAll(/events:\s*\[([\s\S]*?)\]/g)].flatMap((match) => (
  [...match[1].matchAll(/'([^']+)'/g)].map((item) => item[1])
))
for (const event of new Set(listedEvents)) {
  if (!eventsDoc.includes(event)) fail(`events.md is missing ${event}`)
}

const statusBlock = errorsSource.slice(
  errorsSource.indexOf('const HTTP_STATUS'),
  errorsSource.indexOf('export function httpStatusForCode'),
)
for (const match of statusBlock.matchAll(/^\s*([A-Z0-9_]+):/gm)) {
  if (!errorsDoc.includes(match[1])) fail(`errors.md is missing ${match[1]}`)
}

for (const name of ['revokeForUser', 'migrationStatus()', 'features.list()', 'GET /v1/health']) {
  if (!sdk.includes(name)) fail(`sdk-api.md is missing ${name}`)
}

const shipped = [
  ['README.md', 'packages/authvora/README.md'],
  ['llms.txt', 'packages/authvora/llms.txt'],
  ['authvora.integration.json', 'packages/authvora/authvora.integration.json'],
  ['LICENSE', 'packages/authvora/LICENSE'],
]
for (const [source, copy] of shipped) {
  if (!existsSync(path.join(root, copy))) {
    fail(`missing ${copy}`)
    continue
  }
  const left = readFileSync(path.join(root, source))
  const right = readFileSync(path.join(root, copy))
  if (!left.equals(right)) fail(`${copy} differs from ${source}. The package build copies it.`)
}

const packageJson = readJson('packages/authvora/package.json')
for (const name of ['README.md', 'llms.txt', 'capabilities.json', 'authvora.integration.json', 'LICENSE']) {
  if (!packageJson.files?.includes(name)) fail(`package files omit ${name}`)
}

const integration = readJson('authvora.integration.json')
if (integration.package !== 'authvora') fail('integration package name')
if (integration.package_version !== packageJson.version) {
  fail(`integration package_version ${integration.package_version} is not ${packageJson.version}`)
}
if (integration.needs_account !== false) fail('integration needs_account')
const recipes = readFileSync(path.join(root, 'scripts/recipes.mjs'), 'utf8')
for (const recipe of integration.recipes ?? []) {
  if (!recipes.includes(`'${recipe.id}'`)) fail(`integration recipe ${recipe.id} is not in scripts/recipes.mjs`)
}
const testedIds = new Set(integration.tested_feature_ids ?? [])
for (const feature of packageManifest.features ?? []) {
  if (feature.status === 'tested' && !testedIds.has(feature.id)) {
    fail(`integration manifest omits tested feature ${feature.id}`)
  }
}
if (!llms.includes('authvora.integration.json')) fail('llms.txt does not link authvora.integration.json')

if (failures.length > 0) {
  console.error('manifest check failed:')
  for (const message of failures) console.error(message)
  process.exit(1)
}
