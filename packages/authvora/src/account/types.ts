import type { AuthvoraUser, SessionSummary } from '../identity/types.js'

export interface GdprIdentity {
  provider: string
  subject: string
  email: string | null
  createdAt: string
}

export interface GdprExport {
  user: AuthvoraUser
  sessions: SessionSummary[]
  identities: GdprIdentity[]
}

export interface AdminUserPage {
  users: AuthvoraUser[]
  nextCursor: string | null
}
