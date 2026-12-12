#!/usr/bin/env node

const args = process.argv.slice(2)
const help = args.length === 0 || args.includes('--help') || args.includes('-h')

const text = `authvora

Self-hosted identity and tenancy SDK.

Usage:
  authvora --help

This CLI is a scaffold. Subcommands are not implemented yet.
`

if (help) {
  process.stdout.write(text)
  process.exit(0)
}

process.stderr.write('NOT_IMPLEMENTED\n')
process.exit(1)
