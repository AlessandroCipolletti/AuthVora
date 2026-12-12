export interface AuthvoraUser {
  id: string
  email: string
  firstName: string | null
  lastName: string | null
  preferredLanguage: string | null
  termsAcceptedAt: string | null
  emailVerifiedAt: string | null
  disabled: boolean
  deletedAt: string | null
  blacklisted: boolean
  isAdmin: boolean
  createdAt: string
  updatedAt: string
}

export interface RequestContext {
  ip?: string | null
  userAgent?: string | null
  label?: string | null
}

export interface SignupInput {
  email: string
  password: string
  firstName?: string | null
  lastName?: string | null
  preferredLanguage?: string | null
  acceptedTermsAndPrivacy?: boolean
}

export interface LoginInput {
  email: string
  password: string
}

export interface UpdateProfileInput {
  firstName?: string | null
  lastName?: string | null
  preferredLanguage?: string | null
}

export interface ChangePasswordInput {
  userId: string
  currentPassword: string
  newPassword: string
}

export interface CreateSessionInput {
  userId: string
  ip?: string | null
  userAgent?: string | null
  label?: string | null
  amr?: string[]
}

export interface SessionResult {
  accessToken: string
  refreshToken: string
  sessionId: string
  user: AuthvoraUser
  tenantId: string | null
  role: string | null
}

export type IssuedSession = SessionResult & Record<string, unknown>

export interface VerifiedAccess {
  user: AuthvoraUser
  sessionId: string
  tenantId: string | null
  role: string | null
  emailVerificationLockout?: boolean
  emailVerificationHoursRemaining?: number | null
}

export interface SessionSummary {
  id: string
  userId: string
  expiresAt: string
  disabled: boolean
  revokedAt: string | null
  ip: string | null
  userAgent: string | null
  label: string | null
  createdAt: string
  lastSeenAt: string
}

export type AuthvoraEventName =
  | 'user.created'
  | 'user.updated'
  | 'session.created'
  | 'session.refreshed'
  | 'session.revoked'
  | 'password.changed'
  | 'email.verified'
  | 'password.reset_requested'
  | 'oauth.linked'
  | 'oauth.unlinked'
  | 'passkey.registered'
  | 'passkey.removed'
  | 'passkey.authenticated'
  | 'totp.enrolled'
  | 'totp.disabled'
  | 'mfa.challenged'
  | 'mfa.verified'
  | 'email_otp.requested'
  | 'email_otp.verified'

export interface AuthvoraEvent {
  schemaVersion: 1
  eventId: string
  event: AuthvoraEventName
  timestamp: string
  userId: string
  sessionId?: string
  reason?: string
  fields?: string[]
  email?: string
  provider?: string
}

export type AuthvoraMailType = 'email_verification' | 'email_verified' | 'password_reset' | 'email_otp'

export interface AuthvoraMailData {
  firstName: string | null
  lastName: string | null
  token?: string
  expiresAt?: string
}

export interface AuthvoraMail {
  type: AuthvoraMailType
  to: string
  locale: string | null
  data: AuthvoraMailData
}

export interface VerificationSendResult {
  message: string
  retryAfterSeconds: number
}

export interface PasswordResetInput {
  token: string
  password: string
}

export interface AuthvoraHooks {
  sendMail?: (message: AuthvoraMail) => Promise<void> | void
  onUserCreated?: (user: AuthvoraUser) => Promise<void> | void
  onSessionIssued?: (session: IssuedSession) => Promise<void> | void
  enrichSession?: (session: SessionResult) => Promise<Record<string, unknown> | void> | Record<string, unknown> | void
  onEvent?: (event: AuthvoraEvent) => Promise<void> | void
}
