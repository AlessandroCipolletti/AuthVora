import { commandError, doctorCommand, featuresListCommand, migrateCommand, migrateStatusCommand, webhooksDeliverCommand } from './commands.js'
import { AuthvoraError } from '../errors.js'

function option(argv: string[], name: string): string | undefined {
  const index = argv.indexOf(name)
  if (index < 0) return undefined
  const value = argv[index + 1]
  if (!value || value.startsWith('--')) {
    throw new AuthvoraError('INVALID_CONFIG', `${name} requires a value.`)
  }
  return value
}

const HELP = `authvora

Self-hosted identity and tenancy SDK.

Usage:
  authvora migrate
  authvora migrate status
  authvora features list
  authvora features enable <id>
  authvora features disable <id>
  authvora doctor
  authvora webhooks deliver
  authvora --help

Flags:
  --features <ids>   Comma-separated feature ids for this command
  --json             Included for agents. Command output is already JSON

Environment:
  AUTHVORA_DATABASE_URL   sqlite:, postgres:, postgresql:, mysql:, or mariadb:
  AUTHVORA_FEATURES       Optional feature ids. Core is always on
  AUTHVORA_SQLITE         better-sqlite3 or node:sqlite

authvora migrate applies the core baseline and each enabled feature baseline.
Features without their own SQL record an empty baseline.
Importing the package does not migrate. autoMigrate defaults to false.
features enable and features disable are not available yet. Set AUTHVORA_FEATURES and run migrate.
Disabling a feature does not drop tables.
authvora webhooks deliver sends due signed deliveries. It needs the webhooks feature and AUTHVORA_WEBHOOK_ENCRYPTION_KEY.
`

function print(value: unknown, code: number): number {
  process.stdout.write(`${JSON.stringify(value, null, 2)}\n`)
  return code
}

export async function main(argv: string[]): Promise<number> {
  const args = argv.slice(2)
  const command = args[0]
  try {
    if (!command || command === '--help' || command === '-h' || command === 'help') {
      process.stdout.write(HELP)
      return 0
    }
    const featuresFlag = option(args, '--features')
    if (command === 'features' && args[1] === 'list') return print(featuresListCommand(), 0)
    if (command === 'features' && (args[1] === 'enable' || args[1] === 'disable')) {
      return print({
        code: 'NOT_IMPLEMENTED',
        message: 'Set AUTHVORA_FEATURES and run authvora migrate. Disabling a feature does not drop tables. There is no drop-tables command.',
      }, 1)
    }
    if (command === 'migrate' && args[1] && args[1] !== 'status') {
      return print({ code: 'INVALID_INPUT', message: `Unknown migrate command ${args[1]}.` }, 1)
    }
    if (command === 'migrate' && args[1] === 'status') return print(await migrateStatusCommand(process.env, featuresFlag), 0)
    if (command === 'migrate') return print(await migrateCommand(process.env, featuresFlag), 0)
    if (command === 'doctor') {
      const report = await doctorCommand(process.env, featuresFlag)
      return print(report, report.ok ? 0 : 1)
    }
    if (command === 'webhooks' && args[1] === 'deliver') return print(await webhooksDeliverCommand(process.env, featuresFlag), 0)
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
