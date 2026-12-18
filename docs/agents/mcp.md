# MCP OAuth

Feature `mcp-oauth` is `tested`. Enable it with `features: ['mcp-oauth']`. It is an OAuth authorization server for a CLI or MCP client. AuthVora does not ship MCP tools. The host publishes protected-resource metadata that points at this issuer.

Redis is not required. Clients, authorization sessions, and refresh tokens live in the host database.

## Routes

| Method | Path | Success |
| --- | --- | --- |
| `GET` | `/.well-known/oauth-authorization-server` | 200 discovery JSON |
| `POST` | `/mcp/oauth/register` | 201 client registration |
| `GET` | `/mcp/oauth/authorize` | 302 |
| `GET` | `/mcp/oauth/continue` | 302 |
| `POST` | `/mcp/oauth/token` | 200 token response |
| `POST` | `/mcp/oauth/revoke` | 200 `{}` |

Discovery JSON includes `authvora_version`, the same value as `AUTHVORA_VERSION`. When the feature is off, discovery and `/mcp/oauth/*` return `FEATURE_DISABLED` (404). Register, token, and revoke do not require `X-Authvora-CSRF`. They accept JSON and `application/x-www-form-urlencoded`. A form `redirect_uris` value may be one URI or a JSON array. Authorize and continue are `GET`. They use the browser session (cookie or bearer) and do not mint that session.

`authvora/mcp` exports `AUTHVORA_VERSION`, `createPkce`, `pkceChallenge`, `authorizationServerMetadata`, `mcpAuthorizeUrl`, and `readAuthorizationRedirect`. The recipe `mcp-loopback` uses those helpers against `createAuthvoraHandler`. It does not open a TCP listener.

## Configuration

| Config | Env | Meaning |
| --- | --- | --- |
| `mcp.scopes` | `AUTHVORA_MCP_SCOPES` | Space-separated scope list. Empty is allowed |
| `mcp.publicBaseUrl` | `AUTHVORA_MCP_PUBLIC_BASE_URL` | Issuer. Optional path, no query, hash, or trailing slash |
| `mcp.loginUrl` | `AUTHVORA_MCP_LOGIN_URL` | Browser login URL used when authorize has no session |
| `mcp.redirectOrigins` | `AUTHVORA_MCP_REDIRECT_ORIGINS` | Comma-separated origins for non-loopback client and hook redirects |

Passing `mcp` replaces those environment variables, including `mcp: {}`. Omitted scope on register or authorize grants every configured scope. A requested scope outside that list is `INVALID_INPUT`. `mcpScopes` may return a subset of the granted scopes. Scopes are host-defined. Example names used in tests are `docs:read` and `docs:write`.

Loopback redirect URIs (`127.0.0.1`, `localhost`, `::1`) are allowed, including `http`. Any other `http` client redirect is rejected. A non-loopback origin must be listed in `mcp.redirectOrigins` as an origin with no path. `oauth.returnUrls` is not reused.

If `mcp.publicBaseUrl` is unset, discovery uses the request origin plus the handler `basePath`. Outside test mode, doctor warns `MCP_PUBLIC_BASE_MISSING` and can still exit 0. `redactConfig` includes `mcpScopes`, `mcpPublicBaseUrl`, `mcpLoginUrl`, and `mcpRedirectOrigins`. Those values are not secrets.

## Clients and grants

Registration ignores a client-supplied `client_id`. The server returns `avc_` plus 32 hex characters. The default `token_endpoint_auth_method` is `none`. A public client that sends a secret is `MCP_CLIENT_INVALID`. `client_secret_post` and `client_secret_basic` return `avs_` plus 64 hex characters once. The database stores the SHA-256 hash.

PKCE `S256` is required. The challenge is 43 base64url characters. A wrong verifier is `MCP_PKCE_INVALID` and does not consume the code. `plain` is rejected. Codes start with `avm_`, last 10 minutes, and are single-use. Replay is `MCP_GRANT_INVALID`.

Authorize without a browser session redirects to `mcp.loginUrl` with `returnUrl` set to `/mcp/oauth/continue?sessionId=`. A client-supplied `returnUrl` is ignored. That continue URL uses `mcp.publicBaseUrl` when it is set. Without that setting, the issuer must be loopback. Any other issuer is `OPEN_REDIRECT`, and no session row is inserted. A missing login URL is `INVALID_CONFIG`, and no session row is inserted. Authorize with a session, or continue after login, redirects to the registered `redirect_uri` with `code` and `state` unless `beforeMcpAuthorizeContinue` returns `{ redirect }`. That redirect must be loopback or an allowlisted origin. Anything else is `OPEN_REDIRECT` and is not sent as `Location`. A hook redirect leaves the session pending so continue can be retried. A second continue after a code was issued is `MCP_GRANT_INVALID`.

`emailVerificationLockout` is passed to the hook when `email-verification` is on. It does not by itself block the grant. A disabled, blacklisted, or deleted user makes `mcp.verifyAccess`, code exchange, and refresh throw `ACCOUNT_DISABLED`. That refusal does not consume the authorization code or rotate the refresh token.

Access tokens use the configured signing algorithm. The default is HS256. Claims are `typ` `authvora_mcp_access`, `sub`, `cid`, `scope`, `iat`, `exp`, and `jti`, and the lifetime is 15 minutes. They are not first-party session cookies. `sessions.verifyAccess` rejects them with `SESSION_EXPIRED`. They are not denylisted. They remain valid until expiry.

Refresh tokens start with `avr_`, last 30 days, and are stored as SHA-256 hashes. Rotation issues a new token in the same family. Presenting a rotated token revokes the family and returns `MCP_GRANT_REUSED`, including when that rotated token is past its own expiry. The replacement is then `MCP_GRANT_INVALID`. An expired refresh token that was never rotated, or a token that is already revoked, is `MCP_GRANT_INVALID`. Revoke sets `revoked_at` on the family. An unknown token still returns 200 `{}` after the client authenticates.

A `resource` value is stored only when it is canonical `https` or loopback `http`. It is not used as a redirect.

## Events

`mcp.client_registered`, `mcp.token_issued`, and `mcp.token_revoked` use `schemaVersion` 1 and include `clientId`. Registration has an empty `userId`. `mcp.token_issued` sets `reason` to `authorization_code` or `refresh_token`. `mcp.token_revoked` sets `reason` to `revoke` or `refresh_reuse`. Events, logs, and tool descriptions must not include client secrets, authorization codes, refresh tokens, or access tokens. Unexpected error text redacts `avs_`, `avr_`, and `avm_` values the same way it redacts `avk_`.

Hard delete of a user cascades authorization sessions and refresh tokens. Pending sessions have a null `user_id` until a code is issued.

## Stop

- Do not reimplement this authorization server in the host.
- Do not hardcode product scope names inside AuthVora. Pass them in `mcp.scopes` or narrow them with `mcpScopes`.
- Do not send the user to a product page from AuthVora. Return that redirect from `beforeMcpAuthorizeContinue`.
- Do not treat an MCP access token as the browser session.
- Do not log client secrets, authorization codes, or refresh tokens.
