import type { AuthvoraMail } from '../identity/types.js'

export { createFakeOAuth } from './fake-oauth.js'
export type { FakeOAuth, FakeOAuthProfile } from './fake-oauth.js'
export { createFakeWebAuthn } from './fake-webauthn.js'
export type { FakeCeremonyOverrides, FakeWebAuthn, FakeWebAuthnOptions } from './fake-webauthn.js'
export { totpCode } from '../totp/crypto.js'

export function createTestContext(): { readonly ready: false } {
  return { ready: false }
}

export interface FakeMailer {
  readonly messages: AuthvoraMail[]
  sendMail: (message: AuthvoraMail) => void
}

export function createFakeMailer(): FakeMailer {
  const messages: AuthvoraMail[] = []
  return {
    messages,
    sendMail(message) {
      messages.push({
        type: message.type,
        to: message.to,
        locale: message.locale ?? null,
        data: {
          firstName: message.data?.firstName ?? null,
          lastName: message.data?.lastName ?? null,
          token: message.data?.token,
          expiresAt: message.data?.expiresAt,
          tenantName: message.data?.tenantName,
        },
      })
    },
  }
}
