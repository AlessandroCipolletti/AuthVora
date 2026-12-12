# Login methods

`AUTHVORA_LOGIN_METHODS` chooses which sign-in buttons the host may offer. Config `loginMethods` wins over the environment. When both are unset, the list is `password`.

A listed method whose feature is off throws `LOGIN_METHOD_FEATURE_DISABLED` at `createAuthvora`. Password maps to `core`. `google`, `facebook`, `github`, and `apple` map to `oauth-google`, `oauth-facebook`, `oauth-github`, and `oauth-apple`. `passkey` maps to `passkeys`. `email_otp` maps to `email-otp`.

`GET /v1/login-methods` is public and returns:

```json
{
  "methods": ["password", "google"],
  "secondFactors": [],
  "totpPolicy": "off",
  "oauth": {
    "google": { "enabled": true, "configured": true },
    "facebook": { "enabled": false, "configured": false },
    "github": { "enabled": false, "configured": false },
    "apple": { "enabled": false, "configured": false }
  }
}
```

`methods` includes `password` when it is listed. It includes an OAuth provider only when that provider is listed, its feature is on, and its credentials are configured. It includes `passkey` only when that method is listed, `passkeys` is on, and the WebAuthn RP id and origin are set. It includes `email_otp` only when that method is listed, `email-otp` is on, and `sendMail` or the development console flag can deliver mail. `secondFactors` and `totpPolicy` (`off`, `optional`, or `required`) are reported from config. When `totp` is enabled and the policy is unset, the policy is `optional`. See [Passkeys](passkeys.md), [TOTP](totp.md), and [Email OTP](email-otp.md).

`enabled` means listed and the feature is on. `configured` means the client id, secret, and redirect URI are set. Apple also needs team id, key id, and a private key `createPrivateKey` can read.

Calling authorize, callback, or exchange when the provider is not listed or not configured returns `LOGIN_METHOD_DISABLED`. Password login does the same when `password` is not listed. Unlink is separate: it needs the OAuth feature, not the login-method list.

`oauth: {}` ignores OAuth environment variables. Omit `oauth` to read them. See [OAuth](oauth.md).
