export const FEATURE_IDS = [
  'email-verification',
  'password-reset',
  'email-change',
  'oauth-google',
  'oauth-facebook',
  'oauth-github',
  'oauth-apple',
  'passkeys',
  'totp',
  'email-otp',
  'tenancy',
  'tenant-api-keys',
  'account-lifecycle',
  'login-abuse-protection',
  'admin-users',
  'mcp-oauth',
  'webhooks',
] as const

export type FeatureId = (typeof FEATURE_IDS)[number]

export const UNSUPPORTED_FEATURE_IDS = ['oauth-discord', 'saml-sso'] as const

export const LOGIN_METHODS = ['password', 'google', 'facebook', 'github', 'apple', 'passkey', 'email_otp'] as const

export type LoginMethod = (typeof LOGIN_METHODS)[number]

export const LOGIN_METHOD_FEATURE = {
  password: 'core',
  google: 'oauth-google',
  facebook: 'oauth-facebook',
  github: 'oauth-github',
  apple: 'oauth-apple',
  passkey: 'passkeys',
  email_otp: 'email-otp',
} as const satisfies Record<LoginMethod, FeatureId | 'core'>

export const SECOND_FACTORS = ['totp'] as const

export type SecondFactor = (typeof SECOND_FACTORS)[number]

export const SECOND_FACTOR_FEATURE = {
  totp: 'totp',
} as const satisfies Record<SecondFactor, FeatureId>

export interface FeatureActivation {
  policy: 'none'
  summary: string
}

export interface FeatureDefinition {
  id: FeatureId
  summary: string
  requires: { all: readonly FeatureId[]; any: readonly FeatureId[] }
  tables: readonly string[]
  routes: readonly string[]
  events: readonly string[]
  tasks: readonly string[]
  config: readonly string[]
  env: readonly string[]
  capabilities: readonly string[]
  activation: FeatureActivation
  liveState: string
  docs: string
}

export interface CoreDefinition {
  id: 'core'
  alwaysOn: true
  summary: string
  tables: readonly string[]
  routes: readonly string[]
  events: readonly string[]
  tasks: readonly string[]
  config: readonly string[]
  env: readonly string[]
  capabilities: readonly string[]
  docs: string
}

const NO_ACTIVATION: FeatureActivation = {
  policy: 'none',
  summary: 'No activation step. Disabling this feature does not drop tables.',
}

const OAUTH_TABLES = [
  'authvora_oauth_identities',
  'authvora_oauth_states',
  'authvora_oauth_exchange_codes',
] as const

const SHARED_TABLES = new Set<string>(OAUTH_TABLES)
const SHARED_EVENTS = new Set(['oauth.linked', 'oauth.unlinked'])

function oauthRoutes(provider: string): string[] {
  return [
    `GET /v1/oauth/${provider}/status`,
    `GET /v1/oauth/${provider}/authorize`,
    `GET /v1/oauth/${provider}/callback`,
    `POST /v1/oauth/${provider}/callback`,
    `POST /v1/oauth/${provider}/exchange`,
    `DELETE /v1/oauth/${provider}`,
  ]
}

function feature(
  def: Omit<FeatureDefinition, 'activation' | 'liveState' | 'tasks' | 'docs'> & {
    tasks?: readonly string[]
    docs?: string
  },
): FeatureDefinition {
  return {
    ...def,
    tasks: def.tasks ?? [],
    docs: def.docs ?? 'docs/features.md',
    activation: NO_ACTIVATION,
    liveState: 'Nothing blocks disable.',
  }
}

export const CORE_FEATURE: CoreDefinition = {
  id: 'core',
  alwaysOn: true,
  summary: 'Users, password hashes, sessions, access-token hashes, schema migrations, feature rows, and audit.',
  tables: [
    'authvora_schema_migrations',
    'authvora_features',
    'authvora_users',
    'authvora_user_passwords',
    'authvora_sessions',
    'authvora_session_accesses',
    'authvora_audit_logs',
  ],
  routes: [
    'GET /v1/health',
    'GET /v1/jwks',
    'GET /v1/login-methods',
    'POST /v1/signup',
    'POST /v1/login',
    'POST /v1/logout',
    'POST /v1/refresh',
    'POST /v1/verify',
    'PATCH /v1/me',
    'GET /v1/sessions',
    'DELETE /v1/sessions/:id',
    'DELETE /v1/sessions',
  ],
  events: [
    'user.created',
    'user.updated',
    'session.created',
    'session.refreshed',
    'session.revoked',
    'password.changed',
  ],
  tasks: [],
  config: [
    'storage.databaseUrl',
    'storage.sqlite',
    'autoMigrate',
    'features',
    'now',
    'mode',
    'loginMethods',
    'jwtSecret',
    'jwtAlg',
    'jwtPrivateKey',
    'jwtKeyId',
    'jwtPreviousPublicKeys',
    'requireAcceptedTerms',
    'signupMode',
    'password.bcryptCost',
    'password.historyLimit',
    'passwordHash',
    'argon2.memoryKib',
    'argon2.timeCost',
    'argon2.parallelism',
    'session.accessTtlSeconds',
    'session.refreshTtlSeconds',
    'authMode',
    'password.policy',
    'cookies.accessName',
    'cookies.refreshName',
    'cookies.domain',
    'cookies.sameSite',
    'cookies.secure',
    'oauth.returnUrls',
  ],
  env: [
    'AUTHVORA_DATABASE_URL',
    'AUTHVORA_SQLITE',
    'AUTHVORA_JWT_SECRET',
    'AUTHVORA_JWT_ALG',
    'AUTHVORA_JWT_PRIVATE_KEY',
    'AUTHVORA_JWT_KEY_ID',
    'AUTHVORA_JWT_PREVIOUS_PUBLIC_KEYS',
    'AUTHVORA_FEATURES',
    'AUTHVORA_LOGIN_METHODS',
    'AUTHVORA_MODE',
    'AUTHVORA_LOG_AUTH_EMAILS_TO_CONSOLE',
    'AUTHVORA_AUTH_MODE',
    'AUTHVORA_SIGNUP_MODE',
    'AUTHVORA_REQUIRE_ACCEPTED_TERMS',
    'AUTHVORA_ACCESS_TTL_SECONDS',
    'AUTHVORA_REFRESH_TTL_SECONDS',
    'AUTHVORA_BCRYPT_COST',
    'AUTHVORA_PASSWORD_HASH',
    'AUTHVORA_PASSWORD_HISTORY_LIMIT',
    'AUTHVORA_COOKIE_ACCESS_NAME',
    'AUTHVORA_COOKIE_REFRESH_NAME',
    'AUTHVORA_COOKIE_DOMAIN',
    'AUTHVORA_COOKIE_SAMESITE',
    'AUTHVORA_COOKIE_SECURE',
    'AUTHVORA_OAUTH_RETURN_URLS',
  ],
  capabilities: ['migrate', 'migrateStatus', 'doctor', 'featureRegistry', 'users', 'sessions'],
  docs: 'docs/agents/host-integration.md',
}

export const FEATURES: Record<FeatureId, FeatureDefinition> = {
  'email-verification': feature({
    id: 'email-verification',
    summary: 'Single-use verification token hashes, grace, and the lockout signal. Columns live on authvora_users.',
    requires: { all: [], any: [] },
    tables: [],
    routes: ['POST /v1/email/confirm', 'POST /v1/email/resend'],
    events: ['email.verified'],
    config: [
      'emailVerification.graceHours',
      'emailVerification.resendCooldownSeconds',
      'emailVerification.tokenTtlHours',
    ],
    env: ['AUTHVORA_SKIP_EMAIL_VERIFICATION'],
    capabilities: ['email-verification'],
    docs: 'docs/agents/email-verification.md',
  }),
  'password-reset': feature({
    id: 'password-reset',
    summary: 'Single-use password reset token hashes on authvora_users. Confirming a reset revokes sessions.',
    requires: { all: [], any: [] },
    tables: [],
    routes: ['POST /v1/password/request-reset', 'POST /v1/password/reset'],
    events: ['password.reset_requested'],
    config: ['passwordReset.ttlSeconds'],
    env: [],
    capabilities: ['password-reset'],
    docs: 'docs/agents/password-reset.md',
  }),
  'email-change': feature({
    id: 'email-change',
    summary: 'Pending email change. The current address stays until the new one confirms a single-use token.',
    requires: { all: [], any: [] },
    tables: ['authvora_email_changes'],
    routes: ['POST /v1/email/change', 'POST /v1/email/change/confirm'],
    events: ['email.change_requested', 'email.changed'],
    config: ['emailChange.ttlHours', 'emailChange.resendCooldownSeconds'],
    env: [],
    capabilities: ['email-change'],
    docs: 'docs/agents/email-change.md',
  }),
  'oauth-google': feature({
    id: 'oauth-google',
    summary: 'Google authorization code. Shares the OAuth identity, state, and exchange tables.',
    requires: { all: [], any: [] },
    tables: OAUTH_TABLES,
    routes: oauthRoutes('google'),
    events: ['oauth.linked', 'oauth.unlinked'],
    config: ['oauth.google.clientId', 'oauth.google.clientSecret', 'oauth.google.redirectUri'],
    env: ['AUTHVORA_GOOGLE_CLIENT_ID', 'AUTHVORA_GOOGLE_CLIENT_SECRET', 'AUTHVORA_GOOGLE_REDIRECT_URI'],
    capabilities: ['oauth-google'],
    docs: 'docs/agents/oauth.md',
  }),
  'oauth-facebook': feature({
    id: 'oauth-facebook',
    summary: 'Facebook authorization code. Shares the OAuth identity, state, and exchange tables.',
    requires: { all: [], any: [] },
    tables: OAUTH_TABLES,
    routes: oauthRoutes('facebook'),
    events: ['oauth.linked', 'oauth.unlinked'],
    config: ['oauth.facebook.clientId', 'oauth.facebook.clientSecret', 'oauth.facebook.redirectUri'],
    env: ['AUTHVORA_FACEBOOK_CLIENT_ID', 'AUTHVORA_FACEBOOK_CLIENT_SECRET', 'AUTHVORA_FACEBOOK_REDIRECT_URI'],
    capabilities: ['oauth-facebook'],
    docs: 'docs/agents/oauth.md',
  }),
  'oauth-github': feature({
    id: 'oauth-github',
    summary: 'GitHub authorization code. Shares the OAuth identity, state, and exchange tables.',
    requires: { all: [], any: [] },
    tables: OAUTH_TABLES,
    routes: oauthRoutes('github'),
    events: ['oauth.linked', 'oauth.unlinked'],
    config: ['oauth.github.clientId', 'oauth.github.clientSecret', 'oauth.github.redirectUri', 'oauth.github.requireVerifiedEmail'],
    env: [
      'AUTHVORA_GITHUB_CLIENT_ID',
      'AUTHVORA_GITHUB_CLIENT_SECRET',
      'AUTHVORA_GITHUB_REDIRECT_URI',
      'AUTHVORA_GITHUB_REQUIRE_VERIFIED_EMAIL',
    ],
    capabilities: ['oauth-github'],
    docs: 'docs/agents/oauth.md',
  }),
  'oauth-apple': feature({
    id: 'oauth-apple',
    summary: 'Sign in with Apple, including form_post. Shares the OAuth identity, state, and exchange tables.',
    requires: { all: [], any: [] },
    tables: OAUTH_TABLES,
    routes: oauthRoutes('apple'),
    events: ['oauth.linked', 'oauth.unlinked'],
    config: [
      'oauth.apple.clientId',
      'oauth.apple.teamId',
      'oauth.apple.keyId',
      'oauth.apple.privateKey',
      'oauth.apple.redirectUri',
    ],
    env: [
      'AUTHVORA_APPLE_CLIENT_ID',
      'AUTHVORA_APPLE_TEAM_ID',
      'AUTHVORA_APPLE_KEY_ID',
      'AUTHVORA_APPLE_PRIVATE_KEY',
      'AUTHVORA_APPLE_REDIRECT_URI',
    ],
    capabilities: ['oauth-apple'],
    docs: 'docs/agents/oauth.md',
  }),
  passkeys: feature({
    id: 'passkeys',
    summary: 'WebAuthn credentials and single-use challenges.',
    requires: { all: [], any: [] },
    tables: ['authvora_webauthn_credentials', 'authvora_webauthn_challenges'],
    routes: [
      'POST /v1/passkeys/register/begin',
      'POST /v1/passkeys/register/finish',
      'POST /v1/passkeys/authenticate/begin',
      'POST /v1/passkeys/authenticate/finish',
      'GET /v1/passkeys',
      'DELETE /v1/passkeys/:id',
    ],
    events: ['passkey.registered', 'passkey.removed', 'passkey.authenticated'],
    config: ['webauthn.rpId', 'webauthn.origin', 'webauthn.publicBaseUrl'],
    env: ['AUTHVORA_WEBAUTHN_RP_ID', 'AUTHVORA_WEBAUTHN_ORIGIN', 'AUTHVORA_PUBLIC_BASE_URL'],
    capabilities: ['passkeys'],
    docs: 'docs/agents/passkeys.md',
  }),
  totp: feature({
    id: 'totp',
    summary: 'TOTP secrets and hashed recovery codes. Policy is off, optional, or required.',
    requires: { all: [], any: [] },
    tables: ['authvora_totp_secrets', 'authvora_totp_recovery_codes', 'authvora_mfa_tokens'],
    routes: [
      'POST /v1/mfa/totp/enroll/begin',
      'POST /v1/mfa/totp/enroll/confirm',
      'POST /v1/mfa/totp/verify',
      'POST /v1/mfa/totp/recovery-codes',
      'DELETE /v1/mfa/totp',
    ],
    events: ['totp.enrolled', 'totp.disabled', 'mfa.challenged', 'mfa.verified'],
    config: ['secondFactors', 'totp.policy', 'totp.pepper'],
    env: ['AUTHVORA_SECOND_FACTORS', 'AUTHVORA_TOTP_POLICY', 'AUTHVORA_TOTP_PEPPER'],
    capabilities: ['totp'],
    docs: 'docs/agents/totp.md',
  }),
  'email-otp': feature({
    id: 'email-otp',
    summary: 'Hashed 6-digit email login codes with a 5-minute lifetime.',
    requires: { all: [], any: [] },
    tables: ['authvora_email_login_otps'],
    routes: ['POST /v1/login/email-otp/request', 'POST /v1/login/email-otp/verify'],
    events: ['email_otp.requested', 'email_otp.verified'],
    config: ['emailOtp.allowSignup'],
    env: ['AUTHVORA_EMAIL_OTP_ALLOW_SIGNUP'],
    capabilities: ['email-otp'],
    docs: 'docs/agents/email-otp.md',
  }),
  tenancy: feature({
    id: 'tenancy',
    summary: 'Tenants, members, hashed invites, and member audit.',
    requires: { all: [], any: [] },
    tables: ['authvora_tenants', 'authvora_tenant_members', 'authvora_tenant_invites', 'authvora_tenant_member_audit'],
    routes: [
      'GET /v1/tenants',
      'POST /v1/tenants',
      'GET /v1/tenants/:id',
      'PATCH /v1/tenants/:id',
      'GET /v1/tenants/:id/members',
      'PATCH /v1/tenants/:id/members/:userId',
      'DELETE /v1/tenants/:id/members/:userId',
      'POST /v1/tenants/:id/invites',
      'POST /v1/tenants/:id/invites/:inviteId/resend',
      'POST /v1/tenants/:id/invites/:inviteId/revoke',
      'POST /v1/invites/:token/accept',
      'POST /v1/tenants/:id/transfer-founder',
    ],
    events: [
      'tenant.created',
      'tenant.renamed',
      'tenant.founder_transferred',
      'member.added',
      'member.removed',
      'member.role_changed',
      'invite.created',
      'invite.accepted',
      'invite.revoked',
      'invite.expired',
    ],
    config: ['createPersonalTenantOnSignup'],
    env: [],
    capabilities: ['tenancy'],
    docs: 'docs/agents/tenancy.md',
  }),
  'tenant-api-keys': feature({
    id: 'tenant-api-keys',
    summary: 'One key per tenant, stored as a prefix and a hash.',
    requires: { all: ['tenancy'], any: [] },
    tables: ['authvora_tenant_api_keys'],
    routes: ['POST /v1/tenants/:id/api-keys/rotate', 'GET /v1/tenants/:id/api-keys'],
    events: ['api_key.rotated'],
    config: [],
    env: [],
    capabilities: ['tenant-api-keys'],
    docs: 'docs/agents/tenant-api-keys.md',
  }),
  'account-lifecycle': feature({
    id: 'account-lifecycle',
    summary: 'Disable, soft delete, hard delete, blacklist, and GDPR export. Flags live on authvora_users.',
    requires: { all: [], any: [] },
    tables: [],
    routes: ['GET /v1/me/export'],
    events: ['user.disabled', 'user.soft_deleted', 'user.hard_deleted'],
    config: [],
    env: [],
    capabilities: ['account-lifecycle'],
    docs: 'docs/agents/account-lifecycle.md',
  }),
  'login-abuse-protection': feature({
    id: 'login-abuse-protection',
    summary: 'Database counters for login, password reset, and one-time-code attempts.',
    requires: { all: [], any: [] },
    tables: ['authvora_auth_attempts'],
    routes: [],
    events: [],
    config: ['loginAbuse.maxFailures', 'loginAbuse.windowMinutes'],
    env: ['AUTHVORA_LOGIN_ABUSE_MAX_FAILURES', 'AUTHVORA_LOGIN_ABUSE_WINDOW_MINUTES'],
    capabilities: ['login-abuse-protection'],
    docs: 'docs/agents/login-abuse.md',
  }),
  'admin-users': feature({
    id: 'admin-users',
    summary: 'Platform-admin user search and get by id.',
    requires: { all: [], any: [] },
    tables: [],
    routes: ['GET /v1/admin/users', 'GET /v1/admin/users/:id'],
    events: [],
    config: [],
    env: [],
    capabilities: ['admin-users'],
    docs: 'docs/agents/admin-users.md',
  }),
  'mcp-oauth': feature({
    id: 'mcp-oauth',
    summary: 'MCP OAuth authorization server with PKCE, dynamic registration, and rotating refresh hashes.',
    requires: { all: [], any: [] },
    tables: ['authvora_mcp_oauth_clients', 'authvora_mcp_authorization_sessions', 'authvora_mcp_refresh_tokens'],
    routes: [
      'GET /.well-known/oauth-authorization-server',
      'POST /mcp/oauth/register',
      'GET /mcp/oauth/authorize',
      'GET /mcp/oauth/continue',
      'POST /mcp/oauth/token',
      'POST /mcp/oauth/revoke',
    ],
    events: ['mcp.client_registered', 'mcp.token_issued', 'mcp.token_revoked'],
    config: ['mcp.scopes', 'mcp.publicBaseUrl', 'mcp.loginUrl', 'mcp.redirectOrigins'],
    env: ['AUTHVORA_MCP_SCOPES', 'AUTHVORA_MCP_PUBLIC_BASE_URL', 'AUTHVORA_MCP_LOGIN_URL', 'AUTHVORA_MCP_REDIRECT_ORIGINS'],
    capabilities: ['mcp-oauth'],
    docs: 'docs/agents/mcp.md',
  }),
  webhooks: feature({
    id: 'webhooks',
    summary: 'Signed outbound HTTP delivery. Endpoint secrets are encrypted. Deliveries are the database outbox.',
    requires: { all: [], any: [] },
    tables: ['authvora_webhook_endpoints', 'authvora_webhook_deliveries'],
    routes: [
      'GET /v1/webhooks/endpoints',
      'POST /v1/webhooks/endpoints',
      'PATCH /v1/webhooks/endpoints/:id',
      'DELETE /v1/webhooks/endpoints/:id',
      'POST /v1/webhooks/deliver',
    ],
    events: ['webhook.delivered', 'webhook.failed'],
    tasks: ['webhooks.deliver'],
    config: ['webhooks.autoDeliver', 'webhooks.allowLoopback', 'webhooks.encryptionKey', 'webhooks.pollIntervalMs'],
    env: ['AUTHVORA_WEBHOOK_ENCRYPTION_KEY', 'AUTHVORA_WEBHOOKS_ALLOW_LOOPBACK'],
    capabilities: ['webhooks'],
    docs: 'docs/agents/webhooks.md',
  }),
}

export const FEATURE_PRESETS = {
  all: FEATURE_IDS,
} as const

function claim(owners: Map<string, string>, featureId: string, values: readonly string[], label: string, shared?: Set<string>): void {
  for (const value of values) {
    const previous = owners.get(value)
    if (!previous) {
      owners.set(value, featureId)
      continue
    }
    if (previous === featureId) continue
    if (shared?.has(value)) continue
    throw new Error(`${label} ${value} is assigned to ${previous} and ${featureId}`)
  }
}

const tableOwners = new Map<string, string>()
const routeOwners = new Map<string, string>()
const envOwners = new Map<string, string>()
const configOwners = new Map<string, string>()
const eventOwners = new Map<string, string>()
const taskOwners = new Map<string, string>()

claim(tableOwners, 'core', CORE_FEATURE.tables, 'Table')
claim(routeOwners, 'core', CORE_FEATURE.routes, 'Route')
claim(envOwners, 'core', CORE_FEATURE.env, 'Env')
claim(configOwners, 'core', CORE_FEATURE.config, 'Config')
claim(eventOwners, 'core', CORE_FEATURE.events, 'Event')
claim(taskOwners, 'core', CORE_FEATURE.tasks, 'Task')

for (const id of FEATURE_IDS) {
  const item = FEATURES[id]
  claim(tableOwners, id, item.tables, 'Table', SHARED_TABLES)
  claim(routeOwners, id, item.routes, 'Route')
  claim(envOwners, id, item.env, 'Env')
  claim(configOwners, id, item.config, 'Config')
  claim(eventOwners, id, item.events, 'Event', SHARED_EVENTS)
  claim(taskOwners, id, item.tasks, 'Task')
}

export function isFeatureId(value: string): value is FeatureId {
  return (FEATURE_IDS as readonly string[]).includes(value)
}

export function isLoginMethod(value: string): value is LoginMethod {
  return (LOGIN_METHODS as readonly string[]).includes(value)
}

export function isSecondFactor(value: string): value is SecondFactor {
  return (SECOND_FACTORS as readonly string[]).includes(value)
}

export class FeatureSelectionError extends Error {
  readonly code: string

  constructor(code: string, message: string) {
    super(message)
    this.name = 'FeatureSelectionError'
    this.code = code
  }
}

export function resolveFeatureSelection(input: string | readonly string[]): FeatureId[] {
  const tokens = (typeof input === 'string' ? input.split(',') : [...input]).map((token) => token.trim()).filter((token) => token.length > 0)
  const selected = new Set<FeatureId>()
  for (const token of tokens) {
    if (token === 'core') continue
    if (token === 'all') {
      for (const id of FEATURE_IDS) selected.add(id)
      continue
    }
    if ((UNSUPPORTED_FEATURE_IDS as readonly string[]).includes(token)) {
      throw new FeatureSelectionError('UNSUPPORTED_FEATURE', `${token} is not a v1 feature.`)
    }
    if (!isFeatureId(token)) {
      throw new FeatureSelectionError('UNKNOWN_FEATURE', `Unknown feature ${token}. Run authvora features list.`)
    }
    selected.add(token)
  }
  const ids = FEATURE_IDS.filter((id) => selected.has(id))
  for (const id of ids) {
    for (const required of FEATURES[id].requires.all) {
      if (!selected.has(required)) {
        throw new FeatureSelectionError('FEATURE_DEPENDENCY_MISSING', `${id} requires ${required}.`)
      }
    }
    const anyOf = FEATURES[id].requires.any
    if (anyOf.length > 0 && !anyOf.some((required) => selected.has(required))) {
      throw new FeatureSelectionError('FEATURE_DEPENDENCY_MISSING', `${id} requires one of ${anyOf.join(', ')}.`)
    }
  }
  return ids
}
