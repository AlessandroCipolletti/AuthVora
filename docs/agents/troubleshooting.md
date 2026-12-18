# Troubleshooting

`authvora doctor --json` is the first check. Exit 1 means an error check failed. Warnings leave `ok` true. The report's `config` is redacted. See [Doctor](doctor.md) and [CLI](../reference/cli.md).

| Code | Cause | What to do |
| --- | --- | --- |
| `INVALID_CONFIG` | A config value or `AUTHVORA_*` variable was rejected at startup | Read the message. Production rejects console mail, skipped verification, webhook loopback, a bcrypt cost under 12, Argon2id below 19 MiB or time 2, a missing `@node-rs/argon2` when that algorithm is selected, and an OAuth transport override |
| `UNKNOWN_FEATURE` | The id is not in the registry | `authvora features list` |
| `UNSUPPORTED_FEATURE` | `oauth-discord` or `saml-sso` | Leave it off. Those are not v1 features |
| `INVALID_EMAIL_CHANGE_TOKEN` | The email-change token is missing, expired, or already used | Request a new change. The current address stays until confirm |
| `FEATURE_DEPENDENCY_MISSING` | `tenant-api-keys` without `tenancy` | `authvora features enable tenant-api-keys --plan` includes `tenancy` |
| `DATABASE_UNREACHABLE` | The URL did not open, or `pg` / `mysql2` is missing | Fix `AUTHVORA_DATABASE_URL` and install the optional driver |
| `MIGRATIONS_PENDING` | Baselines or tables are missing | `authvora migrate` or `features enable <id> --apply` |
| `JWT_SECRET_MISSING` / `JWT_SECRET_WEAK` | The signing secret is absent, short, or low-entropy | Set a long random `AUTHVORA_JWT_SECRET`. Production fails doctor. Development warns |
| `JWT_KEY_MISSING` / `JWT_KEY_INVALID` | EdDSA is selected and the private key is missing or not PKCS8 Ed25519 | Set `AUTHVORA_JWT_PRIVATE_KEY`. Previous keys must be Ed25519 public PEMs. Production fails doctor |
| `OAUTH_CREDENTIALS_MISSING` | A listed provider has no client id, secret, or redirect | Set the provider env keys or remove it from `AUTHVORA_LOGIN_METHODS` |
| `OAUTH_METHOD_UNLISTED` | The feature is on and the method is not listed | Add it to `AUTHVORA_LOGIN_METHODS` or disable the feature in config |
| `WEBAUTHN_RP_MISSING` | `passkey` is listed without an RP id and origin | Set both, or set `AUTHVORA_PUBLIC_BASE_URL` and accept the derived warning |
| `MAIL_ADAPTER_MISSING` | Doctor is running in the CLI, or the server has no `sendMail` | Pass `sendMail` to `createAuthvora`. The CLI warning is expected |
| `MAIL_ADAPTER_CONSOLE` | Mail is printed with `AUTHVORA_LOG_AUTH_EMAILS_TO_CONSOLE` | Turn it off before production and pass `sendMail` |
| `EMAIL_OTP_MAIL_MISSING` | `email_otp` is listed and mail cannot be sent | Pass `sendMail` or remove the method |
| `TOTP_PEPPER_MISSING` / `TOTP_PEPPER_WEAK` | `totp` is on without a strong pepper | Set `AUTHVORA_TOTP_PEPPER`. Production fails doctor |
| `WEBHOOK_KEY_MISSING` / `WEBHOOK_KEY_WEAK` | `webhooks` is on without a strong encryption key | Set `AUTHVORA_WEBHOOK_ENCRYPTION_KEY` |
| `LOGIN_ABUSE_DISABLED` | The attempt counter feature is off | Enable `login-abuse-protection` before public login |
| `LOGIN_METHOD_FEATURE_DISABLED` | A listed method's feature is off | Enable the feature or remove the method |
| `SQLITE_DRIVER_FALLBACK` | `better-sqlite3` did not load | Install it, or accept `node:sqlite` for a single host |

`init --dry-run` prints the file plan and writes nothing. `init --apply` skips files that already exist. Pass `--force` to overwrite `authvora.host.example.ts`, `.env.authvora.example`, and `README.authvora.md`.

`features disable --apply` is rejected. There is no drop-tables command. Remove the id from `AUTHVORA_FEATURES` when the plan says `blocked` is false. `--features` replaces `AUTHVORA_FEATURES` for that command. It does not add extra ids to `features enable`.
