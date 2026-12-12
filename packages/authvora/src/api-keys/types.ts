export interface ApiKeyMeta {
  hasKey: boolean
  prefix: string | null
  createdAt: string | null
  rotatedAt: string | null
}

export interface ApiKeyRotation extends ApiKeyMeta {
  hasKey: true
  apiKey: string
}

export interface ApiKeyPrincipal {
  tenantId: string
  founderUserId: string
}
