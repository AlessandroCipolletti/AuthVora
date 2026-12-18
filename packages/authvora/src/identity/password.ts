import { AsyncLocalStorage } from 'node:async_hooks'
import { randomBytes } from 'node:crypto'
import { compare, hash } from 'bcryptjs'
import { AuthvoraError, isAuthvoraError } from '../errors.js'

const LOWER = /[a-z]/
const UPPER = /[A-Z]/
const DIGIT = /\d/
export const BCRYPT_MAX_BYTES = 72
export const ARGON2_MAX_BYTES = 256
export const ARGON2_PACKAGE = '@node-rs/argon2'
export const ARGON2_PRODUCTION_FLOOR = { memoryKib: 19 * 1024, timeCost: 2, parallelism: 1 } as const
export const ARGON2_TEST_DEFAULT = { memoryKib: 32, timeCost: 1, parallelism: 1 } as const

const BCRYPT_HASH = /^\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}$/
const ARGON2ID_HASH = /^\$argon2id\$v=\d+\$m=(\d+),t=(\d+),p=(\d+)\$[^$]+\$[^$]+$/

export interface PasswordPolicyResult {
  valid: boolean
  missing: string[]
}

export type PasswordPolicy = (password: string) => boolean | { valid: boolean; missing?: readonly string[] }

export type PasswordHashAlgorithm = 'bcrypt' | 'argon2id'

export interface Argon2Settings {
  memoryKib: number
  timeCost: number
  parallelism: number
}

export interface PasswordHashOptions {
  algorithm: PasswordHashAlgorithm
  bcryptCost: number
  argon2: Argon2Settings
}

type ModuleLoader = (specifier: string) => Promise<unknown>

interface Argon2Binding {
  hash: (password: string, options: Record<string, unknown>) => Promise<string>
  verify: (hashed: string, password: string) => Promise<boolean>
  algorithm: number
}

const argon2Loaders = new AsyncLocalStorage<ModuleLoader>()
const dummyHashes = new Map<string, Promise<string>>()

export function withArgon2Loader<T>(loader: ModuleLoader, run: () => Promise<T>): Promise<T> {
  return argon2Loaders.run(loader, run)
}

function defaultLoad(moduleName: string): Promise<unknown> {
  const importer = new Function('moduleName', 'return import(moduleName)') as (name: string) => Promise<unknown>
  return importer(moduleName)
}

export function hashKind(passwordHash: string): PasswordHashAlgorithm | 'unknown' {
  if (BCRYPT_HASH.test(passwordHash)) return 'bcrypt'
  if (ARGON2ID_HASH.test(passwordHash)) return 'argon2id'
  return 'unknown'
}

export function isAcceptablePasswordHash(passwordHash: string): boolean {
  return BCRYPT_HASH.test(passwordHash) || ARGON2ID_HASH.test(passwordHash)
}

export function maxPasswordBytes(algorithm: PasswordHashAlgorithm): number {
  return algorithm === 'argon2id' ? ARGON2_MAX_BYTES : BCRYPT_MAX_BYTES
}

export function argon2Params(passwordHash: string): Argon2Settings | undefined {
  const match = ARGON2ID_HASH.exec(passwordHash)
  if (!match) return undefined
  return {
    memoryKib: Number(match[1]),
    timeCost: Number(match[2]),
    parallelism: Number(match[3]),
  }
}

export function needsRehash(passwordHash: string, options: PasswordHashOptions, password?: string): boolean {
  const kind = hashKind(passwordHash)
  if (kind === 'unknown') return false
  if (password !== undefined && passwordTooLong(password, maxPasswordBytes(options.algorithm))) return false
  if (kind !== options.algorithm) return true
  if (kind !== 'argon2id') return false
  const stored = argon2Params(passwordHash)
  if (!stored) return false
  return stored.memoryKib < options.argon2.memoryKib || stored.timeCost < options.argon2.timeCost
}

export function defaultPasswordPolicy(password: string, maxBytes = BCRYPT_MAX_BYTES): PasswordPolicyResult {
  const missing: string[] = []
  if (password.length < 8) missing.push('minLength')
  if (Buffer.byteLength(password) > maxBytes) missing.push('maxLength')
  if (!LOWER.test(password)) missing.push('lowercase')
  if (!UPPER.test(password) && !DIGIT.test(password)) missing.push('uppercaseOrDigit')
  return { valid: missing.length === 0, missing }
}

export function evaluatePassword(password: string, policy?: PasswordPolicy, maxBytes = BCRYPT_MAX_BYTES): PasswordPolicyResult {
  const result = policy ? hostPasswordPolicy(password, policy) : defaultPasswordPolicy(password, maxBytes)
  if (Buffer.byteLength(password) <= maxBytes || result.missing.includes('maxLength')) {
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

export function passwordTooLong(password: string, maxBytes = BCRYPT_MAX_BYTES): boolean {
  return Buffer.byteLength(password) > maxBytes
}

export async function hashPassword(password: string, options: PasswordHashOptions): Promise<string> {
  if (passwordTooLong(password, maxPasswordBytes(options.algorithm))) {
    throw new AuthvoraError('PASSWORD_TOO_WEAK', 'Password does not meet the policy.', { missing: ['maxLength'] })
  }
  if (options.algorithm === 'bcrypt') return hash(password, options.bcryptCost)
  return hashArgon2(password, options)
}

/** One compare of the relevant algorithm whether or not the account has a hash. */
export async function passwordsMatch(password: string, passwordHash: string | undefined, options: PasswordHashOptions): Promise<boolean> {
  const stored = passwordHash ? hashKind(passwordHash) : undefined
  const kind = stored === 'bcrypt' || stored === 'argon2id' ? stored : options.algorithm
  const unusable = !passwordHash || stored === 'unknown' || password.length === 0 || passwordTooLong(password, maxPasswordBytes(kind))
  if (unusable) {
    await compareDummy(kind, options, password)
    return false
  }
  if (kind === 'bcrypt') return compare(password, passwordHash)
  return (await loadArgon2()).verify(passwordHash, password)
}

export async function loadArgon2(): Promise<Argon2Binding> {
  const load = argon2Loaders.getStore() ?? defaultLoad
  let loaded: unknown
  try {
    loaded = await load(ARGON2_PACKAGE)
  } catch (error) {
    if (isAuthvoraError(error)) throw error
    throw missingArgon2()
  }
  const record = loaded !== null && typeof loaded === 'object' ? (loaded as Record<string, unknown>) : {}
  const nested = record.default
  const fromDefault = nested !== null && typeof nested === 'object' ? (nested as Record<string, unknown>) : {}
  const hashFn = readFunction(record.hash ?? fromDefault.hash)
  const verifyFn = readFunction(record.verify ?? fromDefault.verify)
  if (!hashFn || !verifyFn) throw missingArgon2()
  const algorithms = record.Algorithm ?? fromDefault.Algorithm
  const algorithm = algorithms !== null && typeof algorithms === 'object' ? (algorithms as { Argon2id?: number }).Argon2id : undefined
  return {
    hash: hashFn as Argon2Binding['hash'],
    verify: verifyFn as Argon2Binding['verify'],
    algorithm: typeof algorithm === 'number' ? algorithm : 2,
  }
}

function missingArgon2(): AuthvoraError {
  return new AuthvoraError('INVALID_CONFIG', `Optional package "${ARGON2_PACKAGE}" is not installed.`)
}

function readFunction(value: unknown): ((...args: never[]) => unknown) | undefined {
  return typeof value === 'function' ? (value as (...args: never[]) => unknown) : undefined
}

function argon2Options(options: PasswordHashOptions): Record<string, unknown> {
  return {
    memoryCost: options.argon2.memoryKib,
    timeCost: options.argon2.timeCost,
    parallelism: options.argon2.parallelism,
  }
}

async function hashArgon2(password: string, options: PasswordHashOptions): Promise<string> {
  const binding = await loadArgon2()
  return binding.hash(password, { ...argon2Options(options), algorithm: binding.algorithm })
}

async function compareDummy(kind: 'bcrypt' | 'argon2id', options: PasswordHashOptions, password: string): Promise<void> {
  const key = kind === 'bcrypt' ? `bcrypt:${options.bcryptCost}` : `argon2id:${options.argon2.memoryKib}:${options.argon2.timeCost}:${options.argon2.parallelism}`
  let pending = dummyHashes.get(key)
  if (!pending) {
    const secret = randomBytes(32).toString('hex')
    pending = kind === 'bcrypt' ? hash(secret, options.bcryptCost) : hashArgon2(secret, options)
    dummyHashes.set(key, pending)
  }
  const dummy = await pending
  const probe = passwordTooLong(password, maxPasswordBytes(kind)) || password.length === 0 ? 'password-too-long' : password
  if (kind === 'bcrypt') {
    await compare(probe, dummy)
    return
  }
  await (await loadArgon2()).verify(dummy, probe)
}
