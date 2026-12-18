import type { Tenant, TenantActor, TenantRole } from '../tenancy/types.js'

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
  captchaToken?: string | null
}

export interface CaptchaVerifyInput {
  action: 'signup' | 'login' | 'otp'
  token: string | null
  email: string | null
  ip: string | null
}

export interface SignupInput {
  email: string
  password: string
  firstName?: string | null
  lastName?: string | null
  preferredLanguage?: string | null
  acceptedTermsAndPrivacy?: boolean
  inviteToken?: string | null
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
  role: TenantRole | null
}

export type IssuedSession = SessionResult & Record<string, unknown>

export interface VerifiedAccess {
  user: AuthvoraUser
  sessionId: string
  tenantId: string | null
  role: TenantRole | null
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
  | 'email.change_requested'
  | 'email.changed'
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
  | 'tenant.created'
  | 'tenant.renamed'
  | 'tenant.founder_transferred'
  | 'member.added'
  | 'member.removed'
  | 'member.role_changed'
  | 'invite.created'
  | 'invite.accepted'
  | 'invite.revoked'
  | 'invite.expired'
  | 'api_key.rotated'
  | 'user.disabled'
  | 'user.soft_deleted'
  | 'user.hard_deleted'
  | 'mcp.client_registered'
  | 'mcp.token_issued'
  | 'mcp.token_revoked'
  | 'webhook.delivered'
  | 'webhook.failed'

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
  tenantId?: string
  targetUserId?: string
  inviteId?: string
  clientId?: string
  /** Set on webhook.delivered and webhook.failed. */
  endpointId?: string
}

export interface McpAuthorizeContinueInput {
  user: AuthvoraUser
  clientId: string
  scopes: readonly string[]
  authorizationSessionId: string
  continueUrl: string
  emailVerificationLockout: boolean
}

export interface McpScopesInput {
  userId: string
  clientId: string
  requested: readonly string[]
}

export type AuthvoraMailType =
  | 'email_verification'
  | 'email_verified'
  | 'email_change'
  | 'email_change_notice'
  | 'password_reset'
  | 'email_otp'
  | 'tenant_invite'

export interface AuthvoraMailData {
  firstName: string | null
  lastName: string | null
  token?: string
  expiresAt?: string
  /** Set on the current-address notice. That message has no token and no link. */
  newEmail?: string
  tenantName?: string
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

export interface EmailChangeRequest {
  email: string
  currentPassword?: string
}

export interface EmailChangeRequestResult {
  ok: true
  retryAfterSeconds: number
}

export interface PasswordResetInput {
  token: string
  password: string
}

/** `invite` stores a new invite. `accept` redeems one that is still pending. */
export interface CanInviteMembersCheck {
  action: 'invite' | 'accept'
  inviteId?: string
}

export interface AuthvoraHooks {
  sendMail?: (message: AuthvoraMail) => Promise<void> | void
  onUserCreated?: (user: AuthvoraUser) => Promise<void> | void
  onSessionIssued?: (session: IssuedSession) => Promise<void> | void
  enrichSession?: (session: SessionResult) => Promise<Record<string, unknown> | void> | Record<string, unknown> | void
  onEvent?: (event: AuthvoraEvent) => Promise<void> | void
  onTenantCreated?: (tenant: Tenant) => Promise<void> | void
  onInviteAccepted?: (input: { tenantId: string; userId: string; role: TenantRole; inviteId: string }) => Promise<void> | void
  onMemberRemoved?: (input: { tenantId: string; userId: string }) => Promise<void> | void
  onFounderTransferred?: (input: { tenantId: string; fromUserId: string; toUserId: string }) => Promise<void> | void
  onUserDeleted?: (input: { user: AuthvoraUser; mode: 'soft' | 'hard' }) => Promise<void> | void
  canInviteMembers?: (tenantId: string, actor: TenantActor, check?: CanInviteMembersCheck) => Promise<boolean> | boolean
  resolveActiveTenant?: (user: AuthvoraUser, preferredId: string | null) => Promise<string | null | void> | string | null | void
  captchaVerify?: (input: CaptchaVerifyInput) => Promise<boolean | void> | boolean | void
  beforeMcpAuthorizeContinue?: (
    input: McpAuthorizeContinueInput,
  ) => Promise<{ redirect?: string } | void> | { redirect?: string } | void
  mcpScopes?: (input: McpScopesInput) => Promise<readonly string[] | void> | readonly string[] | void
}
