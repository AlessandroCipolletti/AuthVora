import { AuthvoraError } from '../errors.js'

export interface WebAuthnSettings {
  rpId?: string
  origin?: string
  publicBaseUrl?: string
  derived: boolean
}

export function registrableDomain(hostname: string): string {
  const host = hostname.toLowerCase().replace(/\.$/, '')
  if (host === 'localhost' || host.includes(':') || /^\d{1,3}(\.\d{1,3}){3}$/.test(host)) return host
  const labels = host.split('.').filter((label) => label.length > 0)
  if (labels.length <= 2) return labels.join('.')
  return labels.slice(-2).join('.')
}

export function rpIdMatchesOrigin(rpId: string, origin: string): boolean {
  let host = ''
  try {
    const url = new URL(origin)
    if (url.protocol !== 'https:' && url.protocol !== 'http:') return false
    host = url.hostname.toLowerCase()
  } catch {
    return false
  }
  const rp = rpId.trim().toLowerCase()
  if (!rp || rp.includes('/') || rp.includes(':') || rp.includes(' ')) return false
  const suffix = host === rp || host.endsWith(`.${rp}`)
  if (!suffix) return false
  if (rp !== host && !rp.includes('.')) return false
  return true
}

export function cleanOrigin(value: string | undefined, label: string): string | undefined {
  if (value === undefined) return undefined
  const trimmed = value.trim()
  if (!trimmed) return undefined
  let url: URL
  try {
    url = new URL(trimmed)
  } catch {
    throw new AuthvoraError('INVALID_CONFIG', `${label} must be an absolute http(s) URL.`)
  }
  if ((url.protocol !== 'https:' && url.protocol !== 'http:') || url.username || url.password) {
    throw new AuthvoraError('INVALID_CONFIG', `${label} must be an absolute http(s) URL.`)
  }
  return url.origin
}

export function cleanRpId(value: string | undefined): string | undefined {
  if (value === undefined) return undefined
  const rp = value.trim().toLowerCase()
  if (!rp) return undefined
  if (rp.length > 253 || !/^[a-z0-9.-]+$/.test(rp) || rp.startsWith('.') || rp.endsWith('.') || rp.includes('..')) {
    throw new AuthvoraError('INVALID_CONFIG', 'WebAuthn RP ID must be a hostname.')
  }
  return rp
}
