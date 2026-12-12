export type SchemaDialect = 'sqlite' | 'postgres' | 'mysql'

export function quoteIdent(dialect: SchemaDialect, name: string): string {
  if (name !== 'key' && name !== 'interval' && name !== 'user') return name
  if (dialect === 'mysql') return `\`${name}\``
  return `"${name}"`
}

export function isAuthvoraTable(name: string): boolean {
  return /^authvora_[a-z0-9_]+$/.test(name)
}

export function bindParams(params: unknown[] = []): Array<string | number | bigint | null | Uint8Array> {
  return params.map((value) => {
    if (value === undefined || value === null) return null
    if (value === true) return 1
    if (value === false) return 0
    return value
  }) as Array<string | number | bigint | null | Uint8Array>
}

export function splitStatements(sql: string): string[] {
  const parts: string[] = []
  let quote = false
  let start = 0
  for (let cursor = 0; cursor < sql.length; cursor += 1) {
    const char = sql[cursor]
    if (char === "'") {
      if (quote && sql[cursor + 1] === "'") {
        cursor += 1
        continue
      }
      quote = !quote
    }
    if (char === ';' && !quote) {
      const statement = sql.slice(start, cursor).trim()
      if (statement) parts.push(statement)
      start = cursor + 1
    }
  }
  const tail = sql.slice(start).trim()
  if (tail) parts.push(tail)
  return parts
}

export function toPg(sql: string): string {
  let index = 0
  let quote = false
  let output = ''
  for (let cursor = 0; cursor < sql.length; cursor += 1) {
    const char = sql[cursor]
    if (char === "'") {
      if (quote && sql[cursor + 1] === "'") {
        output += "''"
        cursor += 1
        continue
      }
      quote = !quote
      output += char
      continue
    }
    if (char === '?' && !quote) {
      index += 1
      output += `$${index}`
      continue
    }
    output += char
  }
  return output
}

export function normalizeRow<T>(row: unknown): T | undefined {
  if (row === undefined || row === null) return undefined
  if (typeof row !== 'object') return row as T
  const output: Record<string, unknown> = {}
  for (const [key, value] of Object.entries(row as Record<string, unknown>)) {
    if (typeof value === 'bigint') output[key] = Number(value)
    else if (value instanceof Date) output[key] = value.toISOString()
    else output[key] = value
  }
  return output as T
}

export function rowText(row: Record<string, unknown>, key: string): string {
  const found = Object.entries(row).find(([name]) => name.toLowerCase() === key)
  return found ? String(found[1]) : ''
}
