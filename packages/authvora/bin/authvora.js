#!/usr/bin/env node
import { existsSync } from 'node:fs'
import path from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { spawnSync } from 'node:child_process'

const here = path.dirname(fileURLToPath(import.meta.url))
const dist = path.join(here, '../dist/cli/main.js')
const src = path.join(here, '../src/cli/main.ts')

if (existsSync(dist)) {
  const mod = await import(pathToFileURL(dist).href)
  const code = await mod.main(process.argv)
  process.exit(code ?? 0)
}

const result = spawnSync(process.execPath, ['--experimental-strip-types', src, ...process.argv.slice(2)], {
  stdio: 'inherit',
})
process.exit(result.status ?? 1)
