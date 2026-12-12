import { readFileSync } from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

export type AuthvoraManifest = {
  version: number
  features: unknown[]
}

export function readManifest(): AuthvoraManifest {
  const here = path.dirname(fileURLToPath(import.meta.url))
  const file = path.resolve(here, '../../capabilities.json')
  return JSON.parse(readFileSync(file, 'utf8')) as AuthvoraManifest
}
