# Auth modes and CSRF

`authMode` is `bearer`, `cookie`, or `both`. The default is `bearer`. Set it with `authMode` or `AUTHVORA_AUTH_MODE`. Browser hosts that want HttpOnly sessions should use `cookie`. API and mobile clients stay on `bearer`.

| Mode | How the client authenticates | Cookies | CSRF |
| --- | --- | --- | --- |
| `bearer` | `Authorization: Bearer` or a JSON token field | None | Off |
| `cookie` | HttpOnly `authvora_access` and `authvora_refresh` | Set on signup, login, refresh, and other session responses | `X-Authvora-CSRF` on mutating routes |
| `both` | Bearer when `Authorization` is set, otherwise cookies | Set, and the JSON body still includes the tokens | Same header, except requests that already send `Authorization` |

`csrf.enabled` defaults to true for `cookie` and `both`, and to false for `bearer`. `createAuthvoraHandler({ authvora, csrf: { enabled: false } })` turns the check off. Leave it on when cookies are in play.

The header value can be any non-empty string up to 200 characters. Tests and recipes use `1`. A cross-site HTML form cannot set a custom header, which is the CSRF check. `GET` and `HEAD` do not require it. `POST /v1/oauth/:provider/callback` does not either, because Apple posts the form from another site and the OAuth `state` is that flow's CSRF token. `POST /mcp/oauth/register`, `POST /mcp/oauth/token`, and `POST /mcp/oauth/revoke` do not require the header. Those clients are not the browser session. Every other mutating `/v1` route requires the header in cookie mode, including login, signup, refresh, logout, reset, OTP, TOTP, passkeys, and session revoke.

A missing, blank, or oversized header is `CSRF_FAILED` (403). In `both`, a request with `Authorization: Bearer` follows the bearer rule and does not need the header. A request with neither credential is unauthenticated, not a CSRF failure, once the header is present. In bearer mode the same mutation without the header is not `CSRF_FAILED`.

Cookie flags are HttpOnly and `SameSite=Lax`. `Secure` follows HTTPS, `X-Forwarded-Proto`, or `cookies.secure`. `SameSite=None` always sets `Secure`. In `cookie` mode the JSON body omits `accessToken` and `refreshToken`. Do not copy those tokens into `localStorage` or `sessionStorage`. A host that does that accepts XSS theft of the session. `both` still returns the tokens for a client that asked with `Authorization`; do not also store that access token where page scripts can read it if a cookie session exists for the same browser.

CORS is the host's. AuthVora does not reflect arbitrary `Origin` values. Credentialed cookie requests need an explicit origin allowlist in the host, not a reflected origin.

Post-login redirects and OAuth `redirect_uri` values use the host allowlist. Exact match. MCP does not accept a client-supplied login `returnUrl`. AuthVora sets that value to its own continue URL. That URL's origin is `mcp.publicBaseUrl`, or loopback when the public base is unset. Client redirects and `beforeMcpAuthorizeContinue` redirects must be loopback or an origin in `mcp.redirectOrigins`. An open redirect is `OPEN_REDIRECT`.

See [Host integration](host-integration.md) for mount options and [Security](security.md) for the production checklist. The decision is [ADR 0012](../../adr/0012-csrf-and-auth-modes.md).
