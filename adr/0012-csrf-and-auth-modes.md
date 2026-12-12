# ADR 0012: CSRF and auth modes

## Status

Accepted. Date: 2026-12-12.

## Context

Browser cookie sessions are vulnerable to cross-site requests. Bearer tokens in an `Authorization` header are not, because browsers do not attach that header cross-site. Hosts need both shapes: a backend-for-frontend with HttpOnly cookies, and a mobile or SPA client that sends a bearer token. One CSRF policy for both modes either breaks APIs or leaves cookies unprotected.

## Decision

Auth mode is `bearer`, `cookie`, or `both` (config, default `bearer` until the host opts into cookies).

1. **Bearer.** The client sends `Authorization: Bearer`. CSRF checks do not apply. The host must not also store that access token in a place JavaScript can read when a cookie session exists for the same browser.
2. **Cookie.** The handler sets HttpOnly access and refresh cookies ([ADR 0004](0004-session-and-cookies.md)). Mutating requests require a CSRF check when `csrf: { enabled: true }` on the HTTP handler. The check is a double-submit cookie or a custom header (`X-Authvora-CSRF`) that a cross-site form cannot set. Failure is `CSRF_FAILED` (403).
3. **Both.** Cookie-authenticated mutating requests follow the cookie rule. Bearer-authenticated requests follow the bearer rule. A request with neither credential is unauthenticated, not a CSRF failure.
4. Safe methods (`GET`, `HEAD`) do not require the CSRF header.
5. Post-login redirects, OAuth `redirect_uri`, MCP `returnUrl`, and `beforeMcpAuthorizeContinue` redirect targets use a host-configured origin allowlist. Exact match. No open redirect.
6. Agent docs tell hosts: do not put access tokens in `localStorage` or `sessionStorage` when using cookie mode.

`csrf.enabled` defaults to **true** when auth mode is `cookie` or `both`. It defaults to **false** when auth mode is `bearer` only.

## Consequences

- Recipes need one bearer path and one cookie path. The cookie path must fail closed without the CSRF header.
- CORS configuration is the host's. AuthVora does not reflect arbitrary `Origin` values.
- Email verification lockout middleware, if the host wants it, is mounted by the host and calls AuthVora's lockout status helper.
