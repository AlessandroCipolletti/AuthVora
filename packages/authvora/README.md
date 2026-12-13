# authvora

Self-hosted identity and tenancy SDK. `createAuthvora` opens a host database and issues password sessions. Call `migrate()` before use. Email verification, password reset, Google, Facebook, GitHub, and Apple sign-in, passkeys, TOTP, email OTP, tenancy, tenant API keys, account lifecycle, admin user search, login abuse protection, MCP OAuth, and signed webhooks are implemented behind their features. `authvora import` preserves existing ids and bcrypt hashes and does not import sessions. See the repository [llms.txt](../../llms.txt).
