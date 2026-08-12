# Threat model

## Scope

The v0.1 model covers hosted login, headless identity endpoints, OAuth authorization server, session/token stores, dev mailbox/trace, signing keys, config, and Console. Primary assets are credentials, user identity, sessions, OAuth grants, signing keys, audit integrity, redirect control, and availability.

## Credential stuffing

- Argon2id password hashing with a fresh random salt.
- Per-normalized-identity login rate limiter.
- Generic credential error and dummy password verification for unknown accounts.
- Successful and failed attempts are audited without password values.

## User enumeration

- Forgot-password always returns the same accepted response.
- Login uses a generic invalid credential message.
- *Note:* Registration currently reports an existing account for local dev ergonomics. Production deployments should use a non-enumerating policy.

## Session and token theft

- Session cookies are HttpOnly, SameSite=Lax (with Secure for HTTPS).
- Token storage persists only SHA-256 hashes of session, email, auth-code, and refresh-token values. Database disclosure alone does not reveal bearer values.
- Access and ID tokens are short-lived and signed with RS256.
- Session revocation also revokes related refresh tokens.
- Resetting a password revokes all sessions and refresh tokens for the identity.

## Refresh-token replay

- Refresh tokens belong to a family and become used during rotation.
- A conditional database update permits only one rotation winner.
- Reuse detection revokes all family members and the session, emitting `token.refresh_reuse_detected`.

## CSRF

- Hosted forms require a cryptographically random double-submit token in an HttpOnly, SameSite=Strict cookie.
- State-changing headless APIs use non-simple JSON content or POST form semantics.
- SameSite=Lax protects the hosted session on cross-site POST requests.

## XSS and clickjacking

- Hosted pages escape dynamic values.
- Console renders values through React.
- Content Security Policy (CSP) restricts resources to self; frame ancestors are denied.
- Mail HTML renders inside a sandboxed iframe. Only user-activated top navigation is allowed for verification links.
- `X-Content-Type-Options`, `X-Frame-Options`, referrer policy, and `no-store` headers are set.

## Open redirects and code interception

- Redirect URIs must exactly match a registered value. No fragments allowed, and non-local HTTP callbacks are rejected.
- Authorization Code is single-use, expires in 5 minutes, and is bound to the client, redirect URI, user, and S256 PKCE challenge.
- OAuth `state` is returned unchanged; clients must generate and validate it.

## Account linking

Social identity linking is out of scope for v0.1. Future implementations must never link solely using an unverified provider email and must require proof of both identities.

## Key compromise

- RSA key generation uses `rsa` and OS randomness libraries.
- Only public parameters are exposed in JWKS.
- Private key material is stored under the data directory (file storage) and excluded from source control.

## Dev surfaces in production

- Mailbox, traces, and unauthenticated management data are only available in development mode.
- `aegis serve` enforces an HTTPS issuer and fails management requests closed.

## Logging policy

Passwords, cookies, authorization codes, email/reset tokens, raw access/ID/refresh tokens, and private signing keys must never be logged. Development traces use `[REDACTED]` markers for bearer values. Request IDs connect error, audit, and trace records.

## Residual risks

- No independent audit.
- SQLite-only storage and process-local login throttling.
- No administrator authentication or authorization model.
- No external SMTP, online key rotation, WebAuthn, MFA, or breach screening.
- No formal protocol conformance suite or load verification.
