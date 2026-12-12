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
