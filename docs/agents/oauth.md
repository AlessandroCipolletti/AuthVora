# OAuth

`oauth-google`, `oauth-facebook`, `oauth-github`, and `oauth-apple` are `tested`. Each feature must also be listed in `AUTHVORA_LOGIN_METHODS`. See [Login methods](login-methods.md).

An identity is unique on `(provider, subject)`. AuthVora does not create or link a user from the email alone. A new subject whose email already belongs to a user is `OAUTH_EMAIL_IN_USE`. A later login may update the email snapshot on `authvora_oauth_identities`. It does not change `authvora_users.email`.

## Config

Pass `oauth` to replace every OAuth environment variable. Omit `oauth` to read the environment.

| Provider | Config | Environment |
| --- | --- | --- |
| Google | `oauth.google.clientId`, `clientSecret`, `redirectUri` | `AUTHVORA_GOOGLE_CLIENT_ID`, `AUTHVORA_GOOGLE_CLIENT_SECRET`, `AUTHVORA_GOOGLE_REDIRECT_URI` |
| Facebook | `oauth.facebook.clientId`, `clientSecret`, `redirectUri` | `AUTHVORA_FACEBOOK_CLIENT_ID`, `AUTHVORA_FACEBOOK_CLIENT_SECRET`, `AUTHVORA_FACEBOOK_REDIRECT_URI` |
| GitHub | `oauth.github.clientId`, `clientSecret`, `redirectUri`, `requireVerifiedEmail` | `AUTHVORA_GITHUB_CLIENT_ID`, `AUTHVORA_GITHUB_CLIENT_SECRET`, `AUTHVORA_GITHUB_REDIRECT_URI`, `AUTHVORA_GITHUB_REQUIRE_VERIFIED_EMAIL` |
| Apple | `oauth.apple.clientId`, `teamId`, `keyId`, `privateKey`, `redirectUri` | `AUTHVORA_APPLE_CLIENT_ID`, `AUTHVORA_APPLE_TEAM_ID`, `AUTHVORA_APPLE_KEY_ID`, `AUTHVORA_APPLE_PRIVATE_KEY`, `AUTHVORA_APPLE_REDIRECT_URI` |
| Return URLs | `oauth.returnUrls` | `AUTHVORA_OAUTH_RETURN_URLS` |

`redirectUri` may be one URL or `redirectUris` for several. Matching is exact. `privateKey` accepts a PEM string. A literal `\n` is turned into a newline.

`oauth.github.requireVerifiedEmail` defaults to true. `false` is for local development. Production doctor warns `GITHUB_UNVERIFIED_EMAIL`.

`oauth.transport` is for `createFakeOAuth()` in tests. Production startup rejects it (`INVALID_CONFIG`).

Missing credentials do not throw at `createAuthvora`. Doctor reports `OAUTH_CREDENTIALS_MISSING`. Calling authorize, callback, or exchange then returns `LOGIN_METHOD_DISABLED`. A feature that is on but not listed warns `OAUTH_METHOD_UNLISTED` and does not fail doctor. An `http://` redirect or return URL in production warns `OAUTH_INSECURE_REDIRECT`.

`redactConfig` and doctor JSON omit client secrets and the Apple private key.

## Flow

1. `GET /v1/oauth/:provider/authorize` returns 302 to the provider. Query: `redirect_uri` (optional, must be allowlisted), `returnUrl` (optional, must be allowlisted), `acceptedTermsAndPrivacy=true`. A bearer or cookie access token links the identity to that user instead of creating one.
2. The provider returns to `GET` or `POST /v1/oauth/:provider/callback`. Apple uses `response_mode=form_post`, so the callback accepts a form body. The host allowlists `redirect_uri` at the provider and in AuthVora. A `redirect_uri` on the callback, when present, must equal the value stored with that state.
3. Without `returnUrl`, the callback is `200 { exchangeCode, provider, state }`. With an allowlisted `returnUrl`, it is `302` to that URL with `code` and `state` only. Refresh tokens are not placed on the query. After a valid state, a later error redirects to the same URL with `error` and `state`. An unknown state stays JSON and does not redirect.
4. `POST /v1/oauth/:provider/exchange` with `{ code }` mints a session. `amr` is `oauth` and the provider id.

State is a SHA-256 hash in `authvora_oauth_states`, about 10 minutes, single use. The exchange code is a SHA-256 hash in `authvora_oauth_exchange_codes`, about 60 seconds, single use. Replay is `OAUTH_CODE_REUSED`. There is no Redis.

Every provider uses PKCE S256. Google and Apple also send and check a nonce. The ID token must match audience and nonce. Google's issuer is `https://accounts.google.com` or `accounts.google.com`. Apple's issuer is `https://appleid.apple.com`. Facebook checks Graph `debug_token` `app_id` and `user_id`. GitHub requests `read:user` and `user:email`. A missing or unverified GitHub email is `OAUTH_EMAIL_REQUIRED` on every GitHub login, including a repeat. Apple requires an email on the first signup, and that email comes only from the verified identity token. The form `user` JSON supplies the name and is ignored as an email source. A missing token email is `OAUTH_EMAIL_REQUIRED`. A later Apple login can omit the email when the identity already exists. The form name is applied only on that first signup.

A new social user still passes the terms gate and `inviteOnly`. `acceptedTermsAndPrivacy=true` is stored on the state row. Unverified or missing Google, Apple, or Facebook email becomes a null email. An existing identity can still sign in. GitHub is the exception above. A verified provider email sets `emailVerifiedAt`. OAuth signup does not send verification mail.

`DELETE /v1/oauth/:provider` removes the link for the access token's user. It needs the feature, not a current login-method listing or client credentials, so a removed button does not trap the account. The user must keep a password or another OAuth identity. Otherwise the result is `CANNOT_UNLINK_LAST_FACTOR`. A subject owned by someone else is `OAUTH_IDENTITY_IN_USE`.

`GET /v1/oauth/:provider/status` returns `{ provider, enabled, configured }`.

## CSRF and open redirects

`redirect_uri` and `returnUrl` must match the allowlist exactly, including scheme, host, path, and trailing slash. A lookalike host or a userinfo URL is `OAUTH_REDIRECT_MISMATCH` or `OPEN_REDIRECT` and is not sent as a `Location`. When the callback echoes `redirect_uri`, that value must also equal the stored redirect. A mismatch with a stored return URL redirects there with `error` and `state`, never to the echoed URI.

GET requests, including authorize, do not require `X-Authvora-CSRF`. `POST /v1/oauth/:provider/callback` does not either: Apple `form_post` is cross-site, and the state value is the CSRF token. `POST /v1/oauth/:provider/exchange` and `DELETE /v1/oauth/:provider` still require the header in `cookie` and `both` mode. The host should store the state it received before authorize and reject a callback whose echoed state does not match.

## Events

`user.created` on a new social user. `oauth.linked` when an identity row is inserted. `oauth.unlinked` when one is removed. `session.created` on exchange. `provider` is `google`, `facebook`, `github`, or `apple`. Events do not include the subject or tokens.

## Tests

`createFakeOAuth()` from `authvora/testing` signs Google and Apple ID tokens and answers Facebook and GitHub without the network. Pass `transport: fake.transport` on `oauth`. Call `identify(provider, profile)` before the callback. `audience(provider, value)` forces the next token audience, or the Facebook app id, once. `issuer(provider, value)` forces the next Google or Apple issuer once.

Recipes: `login-methods` and `fake-google-login`.
