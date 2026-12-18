import type { AuthvoraUser, SessionSummary } from '../identity/types.js'

export interface GdprIdentity {
  provider: string
  subject: string
  email: string | null
  createdAt: string
}

export interface GdprEmailChange {
  newEmail: string
  expiresAt: string
}

export interface GdprExport {
  user: AuthvoraUser
  sessions: SessionSummary[]
  identities: GdprIdentity[]
  /** Pending address only. The confirmation token hash is not included. */
  emailChange: GdprEmailChange | null
}

export interface AdminUserPage {
  users: AuthvoraUser[]
  nextCursor: string | null
}
