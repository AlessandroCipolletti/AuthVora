import { readFileSync } from 'node:fs'
import { AuthvoraError } from '../errors.js'

/** Reads a JSON array, a JSON object, or NDJSON. Does not open the database. */
export function readImportFile(filePath: string): unknown {
  let text: string
  try {
    text = readFileSync(filePath, 'utf8')
  } catch (error) {
    const code = error && typeof error === 'object' && 'code' in error ? String((error as { code?: unknown }).code ?? '') : ''
    if (code === 'ENOENT') throw new AuthvoraError('INVALID_INPUT', 'Import file was not found.')
    throw new AuthvoraError('INVALID_INPUT', 'Import file could not be read.')
  }
  return parseImportText(text)
}

export function parseImportText(text: string): unknown {
  const trimmed = text.trim()
  if (!trimmed) return []
  try {
    return JSON.parse(trimmed) as unknown
  } catch {
    // Fall through to one JSON value per line.
  }
  const records: unknown[] = []
  for (const line of trimmed.split(/\r?\n/)) {
    const item = line.trim()
    if (!item) continue
    try {
      records.push(JSON.parse(item) as unknown)
    } catch {
      throw new AuthvoraError('INVALID_INPUT', 'Import file is not JSON or NDJSON.')
    }
  }
  if (records.length === 0) throw new AuthvoraError('INVALID_INPUT', 'Import file is not JSON or NDJSON.')
  return records
}
