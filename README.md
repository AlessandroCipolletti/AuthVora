# AuthVora

AuthVora is a self-hosted TypeScript SDK for identity and tenancy: users, sessions, and tenants live in the host database, with no AuthVora account and no hosted control plane. `authvora migrate` creates the core tables. Password signup, login, HTTP sessions, email verification, password reset, Google, Facebook, GitHub, and Apple sign-in, passkeys, TOTP, email OTP, tenancy, tenant API keys, account lifecycle, admin user search, login abuse protection, MCP OAuth, and signed webhooks are implemented. Coding agents should start at [llms.txt](llms.txt).
