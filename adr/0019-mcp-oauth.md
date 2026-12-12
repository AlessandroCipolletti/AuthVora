# ADR 0019: MCP OAuth authorization server

## Status

Accepted. Date: 2026-12-12.

## Context

CLI and MCP clients need a user-consented token without embedding a password in the client. The authorization server is identity work, so it belongs in AuthVora. Product gates (a paywall, a required checkout) are host work. Scopes differ per product and must not be hardcoded.

## Decision

1. Feature id: `mcp-oauth`. Public helpers ship from `authvora/mcp`. Secrets and refresh tokens are not tool-description text.
2. The server implements OAuth for MCP clients: dynamic client registration, authorization, continue, token, and revoke.
3. **PKCE is required** (S256). Public clients have no client secret. Confidential clients store a secret hash.
4. Refresh tokens are stored as hashes and **rotated** on use. Reuse revokes the grant.
5. Tables: `authvora_mcp_oauth_clients`, `authvora_mcp_authorization_sessions`, `authvora_mcp_refresh_tokens`.
6. Scopes are the host string list `AUTHVORA_MCP_SCOPES` or the `mcpScopes` hook. AuthVora hardcodes no product scope names.
7. Authorize continues only when an AuthVora browser session exists. `beforeMcpAuthorizeContinue` may return `{ redirect }` for a host gate. AuthVora does not know why. The redirect and any `returnUrl` must match the origin allowlist ([ADR 0012](0012-csrf-and-auth-modes.md)).
8. Default paths, mountable elsewhere: discovery at `/.well-known/oauth-authorization-server`, then `POST /mcp/oauth/register`, `GET /mcp/oauth/authorize`, `GET /mcp/oauth/continue`, `POST /mcp/oauth/token`, `POST /mcp/oauth/revoke`.
9. Authorization codes are single use and short-lived. State is stored in the database. Redis is not required.
10. Token responses are for the MCP client. They are not a substitute for the first-party session cookie unless the host explicitly uses bearer mode.

## Consequences

- Events: `mcp.client_registered`, `mcp.token_issued`, `mcp.token_revoked`.
- Tests: register, browser session, code, token, refresh rotation, revoke, PKCE failure, and a continue hook that redirects.
- Docs describe a generic host MCP or CLI client. They do not name a private product.
- If the feature is off, these routes are not mounted (`FEATURE_DISABLED`).
