export const NOT_IMPLEMENTED = 'NOT_IMPLEMENTED'

export class AuthvoraError extends Error {
  readonly code: string
  readonly details: Record<string, unknown>

  constructor(code: string, message: string, details: Record<string, unknown> = {}) {
    super(message)
    this.name = 'AuthvoraError'
    this.code = code
    this.details = details
  }
}

export function isAuthvoraError(error: unknown): error is AuthvoraError {
  return error instanceof AuthvoraError
}

export function notImplemented(api: string): never {
  throw new AuthvoraError(NOT_IMPLEMENTED, `${api}: ${NOT_IMPLEMENTED}`)
}

export function redactMessage(error: unknown): string {
  const message = error instanceof Error ? error.message : 'Command failed'
  return message.replace(/([a-z][a-z0-9+.-]*:\/\/)[^@\s/]+@/gi, '$1redacted@')
}

export function sanitizeDbError(error: unknown, code = 'DATABASE_UNREACHABLE'): AuthvoraError {
  if (isAuthvoraError(error)) return error
  return new AuthvoraError(code, redactMessage(error) || 'Database connection failed.')
}
