export const NOT_IMPLEMENTED = 'NOT_IMPLEMENTED'

const HTTP_STATUS: Record<string, number> = {
  INVALID_INPUT: 400,
  INVALID_CONFIG: 500,
  PASSWORD_TOO_WEAK: 400,
  LEGAL_ACCEPTANCE_REQUIRED: 400,
  EMAIL_IN_USE: 409,
  INVALID_CREDENTIALS: 401,
  ACCOUNT_DISABLED: 403,
  SESSION_EXPIRED: 401,
  SESSION_REVOKED: 401,
  LOGIN_METHOD_DISABLED: 403,
  SIGNUP_INVITE_ONLY: 403,
  CSRF_FAILED: 403,
  JWT_SECRET_MISSING: 500,
  JWT_SECRET_WEAK: 500,
  MIGRATIONS_PENDING: 503,
  NOT_FOUND: 404,
  METHOD_NOT_ALLOWED: 405,
  NOT_IMPLEMENTED: 501,
  FEATURE_DISABLED: 404,
  EMAIL_NOT_VERIFIED_LOCKOUT: 403,
  RESEND_COOLDOWN: 429,
  INVALID_VERIFICATION_TOKEN: 400,
  INVALID_RESET_TOKEN: 400,
  EMAIL_SEND_FAILED: 502,
  DATABASE_UNREACHABLE: 503,
  MIGRATION_FAILED: 500,
  UNSUPPORTED_DATABASE: 400,
  UNKNOWN_FEATURE: 400,
  UNSUPPORTED_FEATURE: 400,
  FEATURE_DEPENDENCY_MISSING: 400,
}

export function httpStatusForCode(code: string): number {
  return HTTP_STATUS[code] ?? 500
}

export class AuthvoraError extends Error {
  readonly code: string
  readonly details: Record<string, unknown>
  readonly httpStatus: number

  constructor(code: string, message: string, details: Record<string, unknown> = {}) {
    super(message)
    this.name = 'AuthvoraError'
    this.code = code
    this.details = details
    this.httpStatus = httpStatusForCode(code)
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
