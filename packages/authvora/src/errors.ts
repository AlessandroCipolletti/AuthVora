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
  LOGIN_METHOD_FEATURE_DISABLED: 500,
  OAUTH_STATE_INVALID: 400,
  OAUTH_CODE_INVALID: 400,
  OAUTH_CODE_REUSED: 400,
  OAUTH_REDIRECT_MISMATCH: 400,
  OPEN_REDIRECT: 400,
  MCP_CLIENT_INVALID: 400,
  MCP_PKCE_INVALID: 400,
  MCP_GRANT_INVALID: 400,
  MCP_GRANT_REUSED: 400,
  OAUTH_EMAIL_REQUIRED: 400,
  OAUTH_EMAIL_IN_USE: 409,
  OAUTH_IDENTITY_IN_USE: 409,
  OAUTH_TOKEN_INVALID: 401,
  OAUTH_DENIED: 400,
  OAUTH_PROVIDER_UNAVAILABLE: 502,
  CANNOT_UNLINK_LAST_FACTOR: 409,
  WEBAUTHN_INVALID: 400,
  TOTP_INVALID: 401,
  MFA_REQUIRED: 401,
  EMAIL_OTP_INVALID: 400,
  EMAIL_OTP_EXPIRED: 400,
  TENANT_NOT_FOUND: 404,
  TENANT_FORBIDDEN: 403,
  INVALID_API_KEY: 401,
  ADMIN_REQUIRED: 403,
  USER_NOT_FOUND: 404,
  INVITE_INVALID: 400,
  INVITE_EXPIRED: 400,
  INVITE_EMAIL_MISMATCH: 403,
  INVITE_NOT_ALLOWED: 403,
  ALREADY_MEMBER: 409,
  CANNOT_REMOVE_OWNER: 400,
  SIGNUP_INVITE_ONLY: 403,
  CSRF_FAILED: 403,
  RATE_LIMITED: 429,
  ACCOUNT_TEMPORARILY_LOCKED: 429,
  JWT_SECRET_MISSING: 500,
  JWT_SECRET_WEAK: 500,
  JWT_KEY_MISSING: 500,
  JWT_KEY_INVALID: 500,
  MIGRATIONS_PENDING: 503,
  NOT_FOUND: 404,
  METHOD_NOT_ALLOWED: 405,
  NOT_IMPLEMENTED: 501,
  FEATURE_DISABLED: 404,
  WEBHOOK_URL_REJECTED: 400,
  WEBHOOK_NOT_FOUND: 404,
  WEBHOOK_KEY_MISSING: 500,
  WEBHOOK_KEY_WEAK: 500,
  EMAIL_NOT_VERIFIED_LOCKOUT: 403,
  RESEND_COOLDOWN: 429,
  INVALID_VERIFICATION_TOKEN: 400,
  INVALID_RESET_TOKEN: 400,
  INVALID_EMAIL_CHANGE_TOKEN: 400,
  EMAIL_SEND_FAILED: 502,
  DATABASE_UNREACHABLE: 503,
  MIGRATION_FAILED: 500,
  UNSUPPORTED_DATABASE: 400,
  STORAGE_DRIVER_MISSING: 500,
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
  return message
    .replace(/([a-z][a-z0-9+.-]*:\/\/)[^@\s/]+@/gi, '$1redacted@')
    .replace(/avk_[0-9a-f]{64}/gi, 'avk_redacted')
    .replace(/avs_[0-9a-f]{64}/gi, 'avs_redacted')
    .replace(/avr_[0-9a-f]{64}/gi, 'avr_redacted')
    .replace(/avm_[0-9a-f]{64}/gi, 'avm_redacted')
    .replace(/awhsec_[0-9a-f]{64}/gi, 'awhsec_redacted')
}

export function sanitizeDbError(error: unknown, code = 'DATABASE_UNREACHABLE'): AuthvoraError {
  if (isAuthvoraError(error)) return error
  return new AuthvoraError(code, redactMessage(error) || 'Database connection failed.')
}
