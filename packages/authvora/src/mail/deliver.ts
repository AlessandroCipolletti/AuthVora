import type { ResolvedConfig } from '../config.js'
import { AuthvoraError, isAuthvoraError } from '../errors.js'
import type { AuthvoraMail } from '../identity/types.js'

export async function deliverMail(config: ResolvedConfig, message: AuthvoraMail): Promise<void> {
  if (config.logAuthEmailsToConsole) {
    if (config.mode === 'production') {
      throw new AuthvoraError('INVALID_CONFIG', 'AUTHVORA_LOG_AUTH_EMAILS_TO_CONSOLE is not allowed in production.')
    }
    const token = message.data.token ? `\n${message.data.token}` : ''
    console.log(`[authvora] ${message.type} ${message.to}${token}`)
    return
  }
  if (!config.hooks.sendMail) {
    throw new AuthvoraError('INVALID_CONFIG', 'sendMail is required when email verification, password reset, or email change is enabled.')
  }
  try {
    await config.hooks.sendMail(message)
  } catch (error) {
    if (isAuthvoraError(error) && error.code === 'EMAIL_SEND_FAILED') throw error
    throw new AuthvoraError('EMAIL_SEND_FAILED', 'Email could not be sent.')
  }
}
