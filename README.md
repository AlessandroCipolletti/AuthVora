# AuthVora

AuthVora is a self-hosted TypeScript SDK for identity and tenancy: users, sessions, and tenants live in the host database, with no AuthVora account and no hosted control plane. `authvora migrate` creates the core tables. Password signup, login, HTTP sessions, email verification, and password reset are implemented. OAuth and tenancy are not. Coding agents should start at [llms.txt](llms.txt).
