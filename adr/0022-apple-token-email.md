# ADR 0022: Apple email comes from the identity token

## Status

Accepted. Date: 2026-12-13. Amends [ADR 0020](0020-github-and-apple.md).

## Context

Apple's first authorization can include an email in the signed identity token and again in the unsigned `form_post` `user` JSON. That JSON is not covered by the token signature. Treating it as the account email lets a callback supply an address the token never asserted. The name is different: Apple sends it only in that form body, and not in the token.

## Decision

1. On first Apple signup, email comes only from the verified identity token. `email_verified` must not be false. A missing token email is `OAUTH_EMAIL_REQUIRED`.
2. The form `user` JSON may set `name.firstName` and `name.lastName` on that first signup. It is not an email source.
3. A later login for an existing Apple subject may omit the email. The stored user email stays as it was.

## Consequences

- Hosts cannot complete a first Apple signup from the form email alone. The fake token in tests must carry the address.
- [ADR 0020](0020-github-and-apple.md) point 4 matches this rule.
