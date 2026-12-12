import { randomBytes } from 'node:crypto'
import { compare, hash } from 'bcryptjs'
import { AuthvoraError } from '../errors.js'

const LOWER = /[a-z]/
const UPPER = /[A-Z]/
const DIGIT = /\d/
const MAX_PASSWORD_LENGTH = 72

export interface PasswordPolicyResult {
  valid: boolean
  missing: string[]
}

export type PasswordPolicy = (password: string) => boolean | { valid: boolean; missing?: readonly string[] }

const dummyHashes = new Map<number, Promise<string>>()

export function defaultPasswordPolicy(password: string): PasswordPolicyResult {
  const missing: string[] = []
  if (password.length < 8) missing.push('minLength')
  if (passwordTooLong(password)) missing.push('maxLength')
  if (!LOWER.test(password)) missing.push('lowercase')
  if (!UPPER.test(password) && !DIGIT.test(password)) missing.push('uppercaseOrDigit')
  return { valid: missing.length === 0, missing }
}

export function evaluatePassword(password: string, policy?: PasswordPolicy): PasswordPolicyResult {
  const result = policy ? hostPasswordPolicy(password, policy) : defaultPasswordPolicy(password)
  if (!passwordTooLong(password) || result.missing.includes('maxLength')) {
    return result.missing.includes('maxLength') ? { valid: false, missing: result.missing } : result
  }
  return { valid: false, missing: [...result.missing, 'maxLength'] }
}

function hostPasswordPolicy(password: string, policy: PasswordPolicy): PasswordPolicyResult {
  const result = policy(password)
  if (typeof result === 'boolean') return { valid: result, missing: result ? [] : ['policy'] }
  if (!result || typeof result !== 'object' || result.valid !== true) {
    const missing = result && Array.isArray(result.missing) ? result.missing.filter((item) => typeof item === 'string') : ['policy']
    return { valid: false, missing: missing.length > 0 ? missing : ['policy'] }
  }
  return { valid: true, missing: [] }
}

export function hashPassword(password: string, cost: number): Promise<string> {
  if (passwordTooLong(password)) {
    throw new AuthvoraError('PASSWORD_TOO_WEAK', 'Password does not meet the policy.', { missing: ['maxLength'] })
  }
  return hash(password, cost)
}

function dummyHash(cost: number): Promise<string> {
  let pending = dummyHashes.get(cost)
  if (!pending) {
    pending = hash(randomBytes(32).toString('hex'), cost)
    dummyHashes.set(cost, pending)
  }
  return pending
}

/** One bcrypt compare whether or not the account has a hash, so the two login failures stay close in time. */
export async function passwordsMatch(password: string, passwordHash: string | undefined, cost: number): Promise<boolean> {
  if (passwordTooLong(password) || !passwordHash) {
    await compare(passwordTooLong(password) ? 'password-too-long' : password || ' ', await dummyHash(cost))
    return false
  }
  return compare(password, passwordHash)
}

export function passwordTooLong(password: string): boolean {
  return Buffer.byteLength(password) > MAX_PASSWORD_LENGTH
}
