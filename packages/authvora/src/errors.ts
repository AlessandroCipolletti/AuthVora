export const NOT_IMPLEMENTED = 'NOT_IMPLEMENTED'

export class AuthvoraError extends Error {
  readonly code: string

  constructor(code: string, message: string) {
    super(message)
    this.name = 'AuthvoraError'
    this.code = code
  }
}

export function notImplemented(api: string): never {
  throw new AuthvoraError(NOT_IMPLEMENTED, `${api}: ${NOT_IMPLEMENTED}`)
}
