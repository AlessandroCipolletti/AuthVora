import { quoteIdent, type SchemaDialect } from './sql.js'

export type { SchemaDialect }

/**
 * Core baseline. Identity columns only: no billing, plan, or usage fields.
 * Email verification and password reset store hashes on authvora_users.
 * Optional features add their own tables in later baselines.
 */
export const CORE_SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS authvora_schema_migrations (
  feature VARCHAR(64) NOT NULL,
  version INTEGER NOT NULL,
  checksum VARCHAR(64) NOT NULL,
  applied_at TEXT NOT NULL,
  PRIMARY KEY (feature, version)
);
CREATE TABLE IF NOT EXISTS authvora_features (
  feature VARCHAR(64) PRIMARY KEY,
  enabled_at TEXT NOT NULL,
  activation_status VARCHAR(32) NOT NULL
);
CREATE TABLE IF NOT EXISTS authvora_users (
  id VARCHAR(128) PRIMARY KEY,
  email VARCHAR(320) NOT NULL UNIQUE,
  first_name TEXT,
  last_name TEXT,
  preferred_language TEXT,
  terms_accepted_at TEXT,
  email_verified_at TEXT,
  email_verification_token_hash VARCHAR(128),
  email_verification_expires_at TEXT,
  email_verification_sent_at TEXT,
  password_reset_token_hash VARCHAR(128),
  password_reset_expires_at TEXT,
  disabled INTEGER NOT NULL DEFAULT 0,
  deleted_at TEXT,
  blacklisted INTEGER NOT NULL DEFAULT 0,
  is_admin INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS authvora_user_passwords (
  id VARCHAR(128) PRIMARY KEY,
  user_id VARCHAR(128) NOT NULL,
  password_hash TEXT NOT NULL,
  active INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL,
  FOREIGN KEY (user_id) REFERENCES authvora_users (id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_authvora_user_passwords_user ON authvora_user_passwords (user_id);
CREATE TABLE IF NOT EXISTS authvora_sessions (
  id VARCHAR(128) PRIMARY KEY,
  user_id VARCHAR(128) NOT NULL,
  refresh_token_hash VARCHAR(128) NOT NULL UNIQUE,
  active_tenant_id VARCHAR(128),
  expires_at TEXT NOT NULL,
  disabled INTEGER NOT NULL DEFAULT 0,
  revoked_at TEXT,
  ip VARCHAR(64),
  user_agent TEXT,
  label TEXT,
  created_at TEXT NOT NULL,
  last_seen_at TEXT NOT NULL,
  FOREIGN KEY (user_id) REFERENCES authvora_users (id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_authvora_sessions_user ON authvora_sessions (user_id);
CREATE TABLE IF NOT EXISTS authvora_session_accesses (
  id VARCHAR(128) PRIMARY KEY,
  session_id VARCHAR(128) NOT NULL,
  access_token_hash VARCHAR(128) NOT NULL UNIQUE,
  last_active_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  created_at TEXT NOT NULL,
  FOREIGN KEY (session_id) REFERENCES authvora_sessions (id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_authvora_session_accesses_session ON authvora_session_accesses (session_id);
CREATE TABLE IF NOT EXISTS authvora_audit_logs (
  id VARCHAR(128) PRIMARY KEY,
  actor_user_id VARCHAR(128),
  action VARCHAR(64) NOT NULL,
  target_type VARCHAR(64),
  target_id VARCHAR(128),
  metadata_json TEXT,
  ip VARCHAR(64),
  user_agent TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_authvora_audit_logs_created ON authvora_audit_logs (created_at);
`

export function listCreatedTables(sql: string): string[] {
  return [...sql.matchAll(/CREATE TABLE IF NOT EXISTS (authvora_[a-z0-9_]+)/g)].map((match) => match[1] ?? '').filter((name) => name.length > 0)
}

export function dialectSql(sql: string, dialect: SchemaDialect): string {
  const quotedInterval = quoteIdent(dialect, 'interval')
  let next = sql.replace(/\binterval\b/g, quotedInterval)
  if (dialect === 'mysql') next = next.replace(/CREATE INDEX IF NOT EXISTS/g, 'CREATE INDEX')
  return next
}

/**
 * Shared by oauth-google, oauth-facebook, oauth-github, and oauth-apple.
 * State and exchange codes are single-use. Identity is unique on provider and subject.
 */
export const OAUTH_SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS authvora_oauth_identities (
  id VARCHAR(128) PRIMARY KEY,
  user_id VARCHAR(128) NOT NULL,
  provider VARCHAR(32) NOT NULL,
  subject VARCHAR(255) NOT NULL,
  email VARCHAR(320),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE (provider, subject),
  UNIQUE (user_id, provider),
  FOREIGN KEY (user_id) REFERENCES authvora_users (id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_authvora_oauth_identities_user ON authvora_oauth_identities (user_id);
CREATE TABLE IF NOT EXISTS authvora_oauth_states (
  id VARCHAR(128) PRIMARY KEY,
  provider VARCHAR(32) NOT NULL,
  state_hash VARCHAR(128) NOT NULL UNIQUE,
  code_verifier TEXT,
  nonce TEXT,
  redirect_uri TEXT NOT NULL,
  return_url TEXT,
  accepted_terms INTEGER NOT NULL DEFAULT 0,
  link_user_id VARCHAR(128),
  expires_at TEXT NOT NULL,
  consumed_at TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_authvora_oauth_states_expires ON authvora_oauth_states (expires_at);
CREATE TABLE IF NOT EXISTS authvora_oauth_exchange_codes (
  id VARCHAR(128) PRIMARY KEY,
  provider VARCHAR(32) NOT NULL,
  code_hash VARCHAR(128) NOT NULL UNIQUE,
  user_id VARCHAR(128) NOT NULL,
  expires_at TEXT NOT NULL,
  consumed_at TEXT,
  created_at TEXT NOT NULL,
  FOREIGN KEY (user_id) REFERENCES authvora_users (id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_authvora_oauth_exchange_expires ON authvora_oauth_exchange_codes (expires_at);
`

export function coreSchemaSql(dialect: SchemaDialect): string {
  return dialectSql(CORE_SCHEMA_SQL, dialect)
}

export function oauthSchemaSql(dialect: SchemaDialect): string {
  return dialectSql(OAUTH_SCHEMA_SQL, dialect)
}

/** WebAuthn credentials and single-use challenges. Challenges are stored as hashes. */
export const PASSKEYS_SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS authvora_webauthn_credentials (
  id VARCHAR(128) PRIMARY KEY,
  user_id VARCHAR(128) NOT NULL,
  credential_id VARCHAR(512) NOT NULL UNIQUE,
  public_key TEXT NOT NULL,
  sign_count INTEGER NOT NULL DEFAULT 0,
  transports TEXT,
  aaguid VARCHAR(64),
  nickname VARCHAR(80),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  FOREIGN KEY (user_id) REFERENCES authvora_users (id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_authvora_webauthn_credentials_user ON authvora_webauthn_credentials (user_id);
CREATE TABLE IF NOT EXISTS authvora_webauthn_challenges (
  id VARCHAR(128) PRIMARY KEY,
  challenge_hash VARCHAR(128) NOT NULL UNIQUE,
  type VARCHAR(32) NOT NULL,
  user_id VARCHAR(128),
  email VARCHAR(320),
  step_up INTEGER NOT NULL DEFAULT 0,
  accepted_terms INTEGER NOT NULL DEFAULT 0,
  profile_json TEXT,
  expires_at TEXT NOT NULL,
  consumed_at TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_authvora_webauthn_challenges_expires ON authvora_webauthn_challenges (expires_at);
`

/** TOTP ciphertext, hashed recovery codes, and hashed single-use MFA continuation tokens. */
export const TOTP_SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS authvora_totp_secrets (
  id VARCHAR(128) PRIMARY KEY,
  user_id VARCHAR(128) NOT NULL,
  secret_ciphertext TEXT NOT NULL,
  status VARCHAR(16) NOT NULL,
  created_at TEXT NOT NULL,
  confirmed_at TEXT,
  FOREIGN KEY (user_id) REFERENCES authvora_users (id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_authvora_totp_secrets_user ON authvora_totp_secrets (user_id);
CREATE TABLE IF NOT EXISTS authvora_totp_recovery_codes (
  id VARCHAR(128) PRIMARY KEY,
  user_id VARCHAR(128) NOT NULL,
  code_hash VARCHAR(128) NOT NULL,
  used_at TEXT,
  created_at TEXT NOT NULL,
  FOREIGN KEY (user_id) REFERENCES authvora_users (id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_authvora_totp_recovery_user ON authvora_totp_recovery_codes (user_id);
CREATE TABLE IF NOT EXISTS authvora_mfa_tokens (
  id VARCHAR(128) PRIMARY KEY,
  user_id VARCHAR(128) NOT NULL,
  token_hash VARCHAR(128) NOT NULL UNIQUE,
  purpose VARCHAR(16) NOT NULL,
  amr TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  consumed_at TEXT,
  attempts INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  FOREIGN KEY (user_id) REFERENCES authvora_users (id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_authvora_mfa_tokens_user ON authvora_mfa_tokens (user_id);
`

/** Email login codes. Only the hash is stored. The code lasts 5 minutes. */
export const EMAIL_OTP_SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS authvora_email_login_otps (
  id VARCHAR(128) PRIMARY KEY,
  email VARCHAR(320) NOT NULL,
  code_hash VARCHAR(128) NOT NULL,
  expires_at TEXT NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  consumed_at TEXT,
  ip VARCHAR(64),
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_authvora_email_login_otps_email ON authvora_email_login_otps (email);
`

export function passkeysSchemaSql(dialect: SchemaDialect): string {
  return dialectSql(PASSKEYS_SCHEMA_SQL, dialect)
}

export function totpSchemaSql(dialect: SchemaDialect): string {
  return dialectSql(TOTP_SCHEMA_SQL, dialect)
}

export function emailOtpSchemaSql(dialect: SchemaDialect): string {
  return dialectSql(EMAIL_OTP_SCHEMA_SQL, dialect)
}

/** Tenants, members, hashed invites, and member audit. Invite tokens are SHA-256 hashes. */
export const TENANCY_SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS authvora_tenants (
  id VARCHAR(128) PRIMARY KEY,
  founder_user_id VARCHAR(128) NOT NULL,
  name VARCHAR(80) NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  FOREIGN KEY (founder_user_id) REFERENCES authvora_users (id)
);
CREATE INDEX IF NOT EXISTS idx_authvora_tenants_founder ON authvora_tenants (founder_user_id);
CREATE TABLE IF NOT EXISTS authvora_tenant_members (
  id VARCHAR(128) PRIMARY KEY,
  tenant_id VARCHAR(128) NOT NULL,
  user_id VARCHAR(128) NOT NULL,
  role VARCHAR(16) NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE (tenant_id, user_id),
  FOREIGN KEY (tenant_id) REFERENCES authvora_tenants (id) ON DELETE CASCADE,
  FOREIGN KEY (user_id) REFERENCES authvora_users (id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_authvora_tenant_members_user ON authvora_tenant_members (user_id);
CREATE TABLE IF NOT EXISTS authvora_tenant_invites (
  id VARCHAR(128) PRIMARY KEY,
  tenant_id VARCHAR(128) NOT NULL,
  email VARCHAR(320) NOT NULL,
  token_hash VARCHAR(128) NOT NULL UNIQUE,
  status VARCHAR(16) NOT NULL,
  invited_by_user_id VARCHAR(128) NOT NULL,
  expires_at TEXT NOT NULL,
  last_sent_at TEXT,
  accepted_by_user_id VARCHAR(128),
  accepted_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE (tenant_id, email),
  FOREIGN KEY (tenant_id) REFERENCES authvora_tenants (id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_authvora_tenant_invites_email ON authvora_tenant_invites (email);
CREATE TABLE IF NOT EXISTS authvora_tenant_member_audit (
  id VARCHAR(128) PRIMARY KEY,
  tenant_id VARCHAR(128) NOT NULL,
  actor_user_id VARCHAR(128) NOT NULL,
  target_user_id VARCHAR(128),
  target_email VARCHAR(320),
  invite_id VARCHAR(128),
  action VARCHAR(64) NOT NULL,
  metadata_json TEXT,
  created_at TEXT NOT NULL,
  FOREIGN KEY (tenant_id) REFERENCES authvora_tenants (id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_authvora_tenant_member_audit_tenant ON authvora_tenant_member_audit (tenant_id, created_at);
`

export function tenancySchemaSql(dialect: SchemaDialect): string {
  return dialectSql(TENANCY_SCHEMA_SQL, dialect)
}

/** One key per tenant. The secret is a SHA-256 hash. The prefix is the lookup handle. */
export const TENANT_API_KEYS_SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS authvora_tenant_api_keys (
  id VARCHAR(128) PRIMARY KEY,
  tenant_id VARCHAR(128) NOT NULL UNIQUE,
  prefix VARCHAR(32) NOT NULL,
  secret_hash VARCHAR(128) NOT NULL,
  created_at TEXT NOT NULL,
  rotated_at TEXT NOT NULL,
  FOREIGN KEY (tenant_id) REFERENCES authvora_tenants (id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_authvora_tenant_api_keys_prefix ON authvora_tenant_api_keys (prefix);
`

export function tenantApiKeysSchemaSql(dialect: SchemaDialect): string {
  return dialectSql(TENANT_API_KEYS_SCHEMA_SQL, dialect)
}

/**
 * Login, reset, and one-time-code counters. The key is a SHA-256 of a normalized
 * email or of the client IP. Redis is not used.
 */
export const AUTH_ATTEMPTS_SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS authvora_auth_attempts (
  attempt_key VARCHAR(128) NOT NULL,
  action VARCHAR(32) NOT NULL,
  attempt_count INTEGER NOT NULL,
  window_started_at TEXT NOT NULL,
  locked_until TEXT,
  PRIMARY KEY (attempt_key, action)
);
CREATE INDEX IF NOT EXISTS idx_authvora_auth_attempts_locked ON authvora_auth_attempts (locked_until);
`

export function authAttemptsSchemaSql(dialect: SchemaDialect): string {
  return dialectSql(AUTH_ATTEMPTS_SCHEMA_SQL, dialect)
}

/**
 * MCP OAuth clients, authorization sessions, and refresh tokens.
 * Authorization codes and refresh tokens are SHA-256 hashes. A confidential
 * client secret is stored as a hash. Public clients leave that column null.
 */
export const MCP_OAUTH_SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS authvora_mcp_oauth_clients (
  id VARCHAR(128) PRIMARY KEY,
  client_id VARCHAR(128) NOT NULL UNIQUE,
  client_name VARCHAR(80),
  redirect_uris TEXT NOT NULL,
  scopes TEXT NOT NULL,
  token_endpoint_auth_method VARCHAR(32) NOT NULL,
  client_secret_hash VARCHAR(128),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS authvora_mcp_authorization_sessions (
  id VARCHAR(128) PRIMARY KEY,
  authorization_code_hash VARCHAR(128) UNIQUE,
  client_id VARCHAR(128) NOT NULL,
  redirect_uri TEXT NOT NULL,
  code_challenge VARCHAR(128) NOT NULL,
  code_challenge_method VARCHAR(16) NOT NULL,
  state TEXT,
  state_hash VARCHAR(128),
  resource TEXT,
  scopes TEXT NOT NULL,
  user_id VARCHAR(128),
  status VARCHAR(32) NOT NULL,
  expires_at TEXT NOT NULL,
  consumed_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  FOREIGN KEY (user_id) REFERENCES authvora_users (id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_authvora_mcp_authorization_sessions_client ON authvora_mcp_authorization_sessions (client_id);
CREATE INDEX IF NOT EXISTS idx_authvora_mcp_authorization_sessions_expires ON authvora_mcp_authorization_sessions (expires_at);
CREATE TABLE IF NOT EXISTS authvora_mcp_refresh_tokens (
  id VARCHAR(128) PRIMARY KEY,
  token_hash VARCHAR(128) NOT NULL UNIQUE,
  token_family_id VARCHAR(128) NOT NULL,
  client_id VARCHAR(128) NOT NULL,
  user_id VARCHAR(128) NOT NULL,
  scopes TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  revoked_at TEXT,
  rotated_at TEXT,
  replaced_by_token_id VARCHAR(128),
  created_at TEXT NOT NULL,
  FOREIGN KEY (user_id) REFERENCES authvora_users (id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_authvora_mcp_refresh_tokens_family ON authvora_mcp_refresh_tokens (token_family_id);
CREATE INDEX IF NOT EXISTS idx_authvora_mcp_refresh_tokens_expires ON authvora_mcp_refresh_tokens (expires_at);
`

export function mcpOauthSchemaSql(dialect: SchemaDialect): string {
  return dialectSql(MCP_OAUTH_SCHEMA_SQL, dialect)
}

/**
 * Signed outbound webhooks. The endpoint secret is AES-256-GCM ciphertext.
 * Deliveries are the database outbox. Redis is not used.
 */
export const WEBHOOKS_SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS authvora_webhook_endpoints (
  id VARCHAR(128) PRIMARY KEY,
  url TEXT NOT NULL,
  secret_ciphertext TEXT NOT NULL,
  events TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS authvora_webhook_deliveries (
  id VARCHAR(128) PRIMARY KEY,
  endpoint_id VARCHAR(128) NOT NULL,
  event_id VARCHAR(128) NOT NULL,
  event VARCHAR(64) NOT NULL,
  payload_json TEXT NOT NULL,
  status VARCHAR(16) NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  next_attempt_at TEXT NOT NULL,
  last_error TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE (endpoint_id, event_id),
  FOREIGN KEY (endpoint_id) REFERENCES authvora_webhook_endpoints (id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_authvora_webhook_deliveries_due ON authvora_webhook_deliveries (status, next_attempt_at);
`

export function webhooksSchemaSql(dialect: SchemaDialect): string {
  return dialectSql(WEBHOOKS_SCHEMA_SQL, dialect)
}

/**
 * One pending email change per user. The token is a SHA-256 hash.
 * The current address on authvora_users stays until confirm deletes this row.
 */
export const EMAIL_CHANGE_SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS authvora_email_changes (
  id VARCHAR(128) PRIMARY KEY,
  user_id VARCHAR(128) NOT NULL UNIQUE,
  new_email VARCHAR(320) NOT NULL,
  token_hash VARCHAR(128) NOT NULL,
  expires_at TEXT NOT NULL,
  created_at TEXT NOT NULL,
  FOREIGN KEY (user_id) REFERENCES authvora_users (id) ON DELETE CASCADE
);
`

export function emailChangeSchemaSql(dialect: SchemaDialect): string {
  return dialectSql(EMAIL_CHANGE_SCHEMA_SQL, dialect)
}
