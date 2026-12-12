import { execFileSync } from 'node:child_process'
import { readdirSync, readFileSync, statSync } from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const needle = ['bo', 'os', 'tr', 'ad'].join('')
const skipDirs = new Set(['node_modules', 'dist', '.git', 'coverage'])

function gitList(args) {
  const out = execFileSync('git', args, { cwd: root })
  return out.toString('utf8').split('\0').filter(Boolean)
}

function listTracked() {
  try {
    const tracked = gitList(['ls-files', '-z'])
    const untracked = gitList(['ls-files', '-z', '--others', '--exclude-standard'])
    return [...new Set([...tracked, ...untracked])]
  } catch {
    return null
  }
}

function walk(dir, rels) {
  for (const name of readdirSync(dir)) {
    if (skipDirs.has(name)) continue
    const full = path.join(dir, name)
    const info = statSync(full)
    if (info.isDirectory()) walk(full, rels)
    else rels.push(path.relative(root, full))
  }
}

function hits(rel) {
  let buf
  try {
    buf = readFileSync(path.join(root, rel))
  } catch {
    return false
  }
  if (buf.includes(0)) return false
  return buf.toString('utf8').toLowerCase().includes(needle)
}

const tracked = listTracked()
const files = tracked && tracked.length > 0 ? tracked : []
if (files.length === 0) walk(root, files)

const found = files.filter(hits)
if (found.length > 0) {
  console.error('Branding check failed:')
  for (const file of found) console.error(file)
  process.exit(1)
}
