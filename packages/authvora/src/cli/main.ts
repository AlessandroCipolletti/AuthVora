import { commandError, disableFeatureCommand, doctorCommand, enableFeaturesCommand, featuresListCommand, importCommand, initCommand, inspectCommand, manifestCommand, migrateCommand, migrateStatusCommand, webhooksDeliverCommand } from './commands.js'
import { AuthvoraError } from '../errors.js'
import { AUTHVORA_VERSION } from '../version.js'

const VALUE_FLAGS = new Set(['--features', '--recipe', '--cwd', '--file'])
const BOOLEAN_FLAGS = new Set(['--json', '--apply', '--plan', '--force', '--dry-run', '--help', '-h'])

const HELP = `authvora ${AUTHVORA_VERSION}

Self-hosted identity and tenancy SDK. Command output is JSON. --help is text.

Usage:
  authvora inspect [--cwd dir]
  authvora init [--dry-run | --apply] [--force] [--recipe node|express|nest|next] [--features <ids>] [--cwd dir]
  authvora doctor
  authvora manifest
  authvora features list
  authvora features enable <ids> [--plan | --apply]
  authvora features disable <id> [--plan | --apply]
  authvora migrate
  authvora migrate status
  authvora import users|tenants|members --file <path>
  authvora webhooks deliver
  authvora --help

Flags:
  --json             Accepted. Output is already JSON
  --dry-run          init prints the file plan and writes nothing. This is the default
  --apply            init writes missing files. features enable migrates. features disable rejects this flag
  --plan             features enable and features disable leave the database unchanged. This is the default
  --force            init overwrites authvora.host.example.ts, .env.authvora.example, and README.authvora.md
  --features <ids>   Replaces AUTHVORA_FEATURES for this command. init also writes these ids into .env.authvora.example
  --recipe <name>    node, express, nest, or next
  --cwd <dir>        Directory for inspect and init
  --file <path>      JSON or NDJSON for authvora import

Environment:
  AUTHVORA_DATABASE_URL   sqlite:, postgres:, postgresql:, mysql:, or mariadb:
  AUTHVORA_FEATURES       Optional feature ids. Core is always on
  AUTHVORA_SQLITE         better-sqlite3 or node:sqlite

authvora migrate applies the core baseline and each enabled feature baseline.
Features without their own SQL record an empty baseline.
Importing the package does not migrate. autoMigrate defaults to false.
features enable --plan lists tables, routes, and the AUTHVORA_FEATURES line. --apply migrates.
features disable does not drop tables. --apply is rejected. Remove the id from AUTHVORA_FEATURES after the plan says blocked is false.
authvora webhooks deliver sends due signed deliveries. It needs the webhooks feature and AUTHVORA_WEBHOOK_ENCRYPTION_KEY.
authvora import upserts users, tenants, or members and preserves ids and bcrypt or Argon2id hashes. It does not migrate, and it does not import sessions. Run authvora migrate first. Tenants and members need the tenancy feature. OAuth identities need an oauth feature.
inspect reports the package manager, framework, and whether payvora or filevora is installed. It does not print secret values.
doctor JSON redacts database passwords, the JWT secret, the TOTP pepper, OAuth client secrets, and the webhook encryption key.
The JWT sample written by init is a weak secret. Replace it before doctor can succeed in production.
`

interface ParsedArgs {
  flags: Set<string>
  options: Record<string, string>
  positionals: string[]
}

function parseArgs(args: string[]): ParsedArgs {
  const flags = new Set<string>()
  const options: Record<string, string> = {}
  const positionals: string[] = []
  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index] ?? ''
    if (arg === '--') {
      positionals.push(...args.slice(index + 1))
      break
    }
    if (!arg.startsWith('--') && arg !== '-h') {
      positionals.push(arg)
      continue
    }
    if (VALUE_FLAGS.has(arg)) {
      const value = args[index + 1]
      if (!value || value.startsWith('--')) throw new AuthvoraError('INVALID_CONFIG', `${arg} requires a value.`)
      options[arg] = value
      index += 1
      continue
    }
    if (!BOOLEAN_FLAGS.has(arg)) throw new AuthvoraError('INVALID_INPUT', `Unknown flag ${arg}.`)
    flags.add(arg)
  }
  return { flags, options, positionals }
}

function print(value: unknown, code: number): number {
  process.stdout.write(`${JSON.stringify(value, null, 2)}\n`)
  return code
}

function rejectBoth(flags: Set<string>, left: string, right: string, message: string): void {
  if (flags.has(left) && flags.has(right)) throw new AuthvoraError('INVALID_INPUT', message)
}

export async function main(argv: string[]): Promise<number> {
  try {
    const parsed = parseArgs(argv.slice(2))
    const [command, action, ...rest] = parsed.positionals
    if (!command || command === 'help' || parsed.flags.has('--help') || parsed.flags.has('-h')) {
      process.stdout.write(HELP)
      return 0
    }
    const featuresFlag = parsed.options['--features']
    const env = featuresFlag !== undefined ? { ...process.env, AUTHVORA_FEATURES: featuresFlag } : process.env
    const cwd = parsed.options['--cwd']
    if (command === 'inspect') return print(inspectCommand(cwd, env), 0)
    if (command === 'init') {
      rejectBoth(parsed.flags, '--dry-run', '--apply', 'Pass either --dry-run or --apply.')
      return print(initCommand({
        cwd,
        env,
        apply: parsed.flags.has('--apply'),
        force: parsed.flags.has('--force'),
        recipe: parsed.options['--recipe'],
        features: featuresFlag,
      }), 0)
    }
    if (command === 'manifest') return print(manifestCommand(), 0)
    if (command === 'features' && action === 'list') return print(featuresListCommand(), 0)
    if (command === 'features' && action === 'enable') {
      rejectBoth(parsed.flags, '--plan', '--apply', 'Pass either --plan or --apply.')
      return print(await enableFeaturesCommand(env, rest, { apply: parsed.flags.has('--apply') }), 0)
    }
    if (command === 'features' && action === 'disable') {
      rejectBoth(parsed.flags, '--plan', '--apply', 'Pass either --plan or --apply.')
      return print(disableFeatureCommand(env, rest, { apply: parsed.flags.has('--apply') }), 0)
    }
    if (command === 'features') return print({ code: 'INVALID_INPUT', message: 'Unknown features command. Use list, enable, or disable.' }, 1)
    if (command === 'migrate' && action && action !== 'status') {
      return print({ code: 'INVALID_INPUT', message: `Unknown migrate command ${action}.` }, 1)
    }
    if (command === 'migrate' && action === 'status') return print(await migrateStatusCommand(env, featuresFlag), 0)
    if (command === 'migrate') return print(await migrateCommand(env, featuresFlag), 0)
    if (command === 'doctor') {
      const report = await doctorCommand(env, featuresFlag)
      return print(report, report.ok ? 0 : 1)
    }
    if (command === 'import') {
      if (action !== 'users' && action !== 'tenants' && action !== 'members') {
        return print({ code: 'INVALID_INPUT', message: 'Unknown import command. Use users, tenants, or members.' }, 1)
      }
      const file = parsed.options['--file']
      if (!file) throw new AuthvoraError('INVALID_INPUT', '--file is required.')
      if (rest.length > 0) throw new AuthvoraError('INVALID_INPUT', 'Unexpected arguments.')
      return print(await importCommand(env, action, file, featuresFlag), 0)
    }
    if (command === 'webhooks' && action === 'deliver') return print(await webhooksDeliverCommand(env, featuresFlag), 0)
    if (command === 'webhooks') return print({ code: 'INVALID_INPUT', message: 'Unknown webhooks command. Use authvora webhooks deliver.' }, 1)
    return print({ code: 'INVALID_INPUT', message: `Unknown command ${command}.` }, 1)
  } catch (error) {
    return print(commandError(error), 1)
  }
}

const entry = process.argv[1] ? process.argv[1].replaceAll('\\', '/') : ''
if (entry.endsWith('/cli/main.ts') || entry.endsWith('/cli/main.js')) {
  main(process.argv).then((code) => {
    process.exitCode = code
  }).catch((error: unknown) => {
    const message = error instanceof Error ? error.message : 'Command failed'
    process.stderr.write(`${message}\n`)
    process.exitCode = 1
  })
}
