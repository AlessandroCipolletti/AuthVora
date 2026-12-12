import type { ResolvedConfig } from '../config.js'
import type { DoctorCheck } from '../server/doctor.js'
import { jwtSecretProblem } from '../config.js'
import { emailOtpUsable, mailAdapterConfigured, webauthnConfigured } from '../oauth/login-methods.js'
import { rpIdMatchesOrigin } from '../webauthn/rp.js'

export function factorConfigChecks(config: ResolvedConfig): DoctorCheck[] {
  const checks: DoctorCheck[] = []
  const passkeysOn = config.features.includes('passkeys')
  const passkeyListed = config.loginMethods.includes('passkey')
  if (passkeyListed && !webauthnConfigured(config)) {
    checks.push({
      id: 'webauthn-relying-party',
      ok: false,
      severity: 'error',
      code: 'WEBAUTHN_RP_MISSING',
      detail: 'Passkey login needs AUTHVORA_WEBAUTHN_RP_ID and AUTHVORA_WEBAUTHN_ORIGIN, or a public base URL to derive them.',
    })
  } else if (passkeyListed && webauthnConfigured(config)) {
    checks.push({
      id: 'webauthn-relying-party',
      ok: true,
      severity: 'error',
      code: 'WEBAUTHN_READY',
      detail: 'Passkeys are listed and the relying party is set.',
    })
  }
  if (config.webauthn.derived && (passkeysOn || passkeyListed)) {
    checks.push({
      id: 'webauthn-derived',
      ok: false,
      severity: 'warning',
      code: 'WEBAUTHN_RP_DERIVED',
      detail: 'WebAuthn RP ID or origin was derived from the public base URL. Set both explicitly.',
    })
  }
  if (
    config.webauthn.rpId &&
    config.webauthn.origin &&
    !rpIdMatchesOrigin(config.webauthn.rpId, config.webauthn.origin)
  ) {
    checks.push({
      id: 'webauthn-rp-agreement',
      ok: false,
      severity: config.mode === 'production' ? 'error' : 'warning',
      code: 'WEBAUTHN_RP_MISMATCH',
      detail: 'WebAuthn RP ID is not a registrable suffix of the origin host.',
    })
  }
  if (passkeysOn && !passkeyListed) {
    checks.push({
      id: 'passkey-unlisted',
      ok: false,
      severity: 'warning',
      code: 'PASSKEY_METHOD_UNLISTED',
      detail: 'Feature passkeys is enabled and passkey is not in AUTHVORA_LOGIN_METHODS.',
    })
  }

  const emailOn = config.features.includes('email-otp')
  const emailListed = config.loginMethods.includes('email_otp')
  if (emailListed && !mailAdapterConfigured(config)) {
    checks.push({
      id: 'email-otp-mail',
      ok: false,
      severity: 'error',
      code: 'EMAIL_OTP_MAIL_MISSING',
      detail: 'email_otp is listed and sendMail is not configured.',
    })
  } else if (emailListed && emailOtpUsable(config)) {
    checks.push({
      id: 'email-otp-mail',
      ok: true,
      severity: 'error',
      code: 'EMAIL_OTP_READY',
      detail: 'Email OTP is listed and mail delivery is configured.',
    })
  }
  if (emailOn && !emailListed) {
    checks.push({
      id: 'email-otp-unlisted',
      ok: false,
      severity: 'warning',
      code: 'EMAIL_OTP_METHOD_UNLISTED',
      detail: 'Feature email-otp is enabled and email_otp is not in AUTHVORA_LOGIN_METHODS.',
    })
  }

  if (config.features.includes('totp')) {
    if (!config.secondFactors.includes('totp')) {
      checks.push({
        id: 'totp-unlisted',
        ok: false,
        severity: 'warning',
        code: 'TOTP_FACTOR_UNLISTED',
        detail: 'Feature totp is enabled and totp is not in AUTHVORA_SECOND_FACTORS.',
      })
    }
    if (config.mode !== 'test') {
      const problem = jwtSecretProblem(config.totpPepper)
      const severity = config.mode === 'production' ? 'error' as const : 'warning' as const
      if (!problem) {
        checks.push({
          id: 'totp-pepper',
          ok: true,
          severity: 'error',
          code: 'TOTP_PEPPER_OK',
          detail: 'AUTHVORA_TOTP_PEPPER is set.',
        })
      } else {
        checks.push({
          id: 'totp-pepper',
          ok: false,
          severity,
          code: problem === 'missing' ? 'TOTP_PEPPER_MISSING' : 'TOTP_PEPPER_WEAK',
          detail: problem === 'missing' ? 'AUTHVORA_TOTP_PEPPER is not set.' : 'AUTHVORA_TOTP_PEPPER is too short or too easy to guess.',
        })
      }
    }
  }
  return checks
}
