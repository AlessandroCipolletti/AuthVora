export type McpAuthMethod = 'none' | 'client_secret_basic' | 'client_secret_post'

export interface McpClientRegistration {
  client_id: string
  client_name: string | null
  redirect_uris: string[]
  scope: string
  grant_types: ['authorization_code', 'refresh_token']
  response_types: ['code']
  token_endpoint_auth_method: McpAuthMethod
  client_secret?: string
}

export interface McpAuthorizeInput {
  issuer: string
  accessToken?: string
  query: Record<string, unknown>
}

export interface McpContinueInput {
  issuer: string
  accessToken?: string
  sessionId: string
}

export interface McpRedirect {
  location: string
}

export interface McpTokenResult {
  access_token: string
  token_type: 'Bearer'
  expires_in: number
  refresh_token: string
  scope: string
}

export interface McpAccess {
  userId: string
  clientId: string
  scopes: string[]
  expiresAt: string
}
