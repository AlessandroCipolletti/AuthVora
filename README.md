# AuthVora

AuthVora is a self-hosted TypeScript SDK for identity and tenancy: users, sessions, and tenants live in the host database, with no AuthVora account and no hosted control plane. `authvora migrate` creates the core tables. Password signup, login, HTTP sessions, email verification, password reset, and Google, Facebook, GitHub, and Apple sign-in are implemented. Tenancy is not. Coding agents should start at [llms.txt](llms.txt).
