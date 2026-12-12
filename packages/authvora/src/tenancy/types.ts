export type TenantRole = 'owner' | 'member'

export type InviteStatus = 'pending' | 'accepted' | 'revoked' | 'expired'

export interface Tenant {
  id: string
  name: string
  founderUserId: string
  createdAt: string
  updatedAt: string
}

export interface TenantActor {
  userId: string
  role: TenantRole
  isFounder: boolean
}

export interface TenantSummary {
  id: string
  name: string
  founderUserId: string
  role: TenantRole
  isFounder: boolean
  createdAt: string
  updatedAt: string
}

export interface TenantAccess {
  tenant: Tenant
  role: TenantRole
  isFounder: boolean
  canInviteMembers: boolean
}

export interface TenantMember {
  id: string
  tenantId: string
  userId: string
  email: string
  firstName: string | null
  lastName: string | null
  role: TenantRole
  createdAt: string
}

export interface TenantInvite {
  id: string
  tenantId: string
  email: string
  status: InviteStatus
  invitedByUserId: string
  expiresAt: string
  createdAt: string
}

export interface TenantInviteCreated {
  invite: TenantInvite
  token: string
}

export interface MembershipRecord {
  id: string
  tenantId: string
  userId: string
  role: TenantRole
  createdAt: string
  updatedAt: string
}

export interface InviteRecord {
  id: string
  tenantId: string
  email: string
  tokenHash: string
  status: InviteStatus
  invitedByUserId: string
  expiresAt: string
  lastSentAt: string | null
  acceptedByUserId: string | null
  acceptedAt: string | null
  createdAt: string
  updatedAt: string
}

export interface PayvoraAuthenticateInput {
  user: { isAdmin: boolean }
  tenantId: string
  role: TenantRole | null
  isFounder?: boolean
}

export interface PayvoraAuthenticateResult {
  accountId: string
  isOwner: boolean
  isAdmin: boolean
}
