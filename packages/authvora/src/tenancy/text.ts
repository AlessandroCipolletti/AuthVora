import { AuthvoraError } from '../errors.js'

export function normalizeEmail(value: unknown): string | null {
  if (typeof value !== 'string') return null
  const email = value.trim().toLowerCase()
  if (email.length < 3 || email.length > 320) return null
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return null
  return email
}

export function cleanTenantId(value: unknown): string | null {
  if (typeof value !== 'string') return null
  const id = value.trim()
  if (!/^[A-Za-z0-9_-]{1,128}$/.test(id)) return null
  return id
}

export function requireId(value: unknown, label: string): string {
  const id = cleanTenantId(value)
  if (!id) throw new AuthvoraError('INVALID_INPUT', `${label} is invalid.`)
  return id
}

export function requireTenantId(value: unknown): string {
  return requireId(value, 'Tenant id')
}

export function cleanInviteToken(value: unknown): string | null {
  if (typeof value !== 'string') return null
  const token = value.trim()
  if (token.length < 20 || token.length > 200) return null
  if (!/^[A-Za-z0-9_-]+$/.test(token)) return null
  return token
}

export function cleanTenantName(value: unknown): string {
  if (typeof value !== 'string') throw new AuthvoraError('INVALID_INPUT', 'Tenant name is required.')
  const name = value.trim()
  if (name.length < 1 || name.length > 80) throw new AuthvoraError('INVALID_INPUT', 'Tenant name must be 1 to 80 characters.')
  for (const char of name) {
    const code = char.charCodeAt(0)
    if (code <= 31 || code === 127) throw new AuthvoraError('INVALID_INPUT', 'Tenant name is invalid.')
  }
  return name
}

export function personalTenantName(user: { email: string; firstName: string | null }): string {
  const first = user.firstName?.trim()
  if (first) return first.slice(0, 80)
  const local = user.email.split('@')[0]?.trim()
  if (local) return local.slice(0, 80)
  return 'Personal'
}

export function cleanRole(value: unknown): 'owner' | 'member' {
  if (value === 'owner' || value === 'member') return value
  throw new AuthvoraError('INVALID_INPUT', 'Role must be owner or member.')
}
