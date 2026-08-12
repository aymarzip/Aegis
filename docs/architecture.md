# Architecture

Aegis is a modular monolith shipped as a single binary and single database. Identity, OAuth, sessions, audit, development tools, static assets, and migrations run within one process and share a transactional boundary.

## Runtime components

```text
HTTP request
    │
    ├── hosted forms ───── CSRF + session cookie
    ├── /api/v1 ───────── identity and management JSON
    ├── /oauth ────────── authorization, token, userinfo, revoke
    ├── /.well-known ──── discovery and JWKS
    └── static assets ─── Console, Mailbox and Playground
                               │
                        application state
                               │
        ┌───────────┬─────────┼─────────┬──────────┐
        users     sessions   codes   refresh     audit/trace
        └───────────┴─────────┼─────────┴──────────┘
                            SQLite
```

## Trust boundaries

- Hosted forms use an HttpOnly, SameSite session cookie and a double-submit CSRF token.
- Headless endpoints accept JSON and expose a consistent error envelope.
- OAuth clients are untrusted. Client ID, redirect URI, authorization code, and PKCE verifier are validated together.
- Development tools are reachable only when started in development mode. Production management authentication is fail-closed in v0.1.
- Token storage persists only hashes of session, email, authorization-code, and refresh tokens.
- Key material (RSA private key) stays under the configured data directory and never appears in API output or traces.

## Persistence

SQLite uses foreign keys and WAL mode. Refresh rotation concurrency is handled via a conditional update (`used_at IS NULL AND revoked_at IS NULL`), ensuring a single winner. Observing an already-used refresh token revokes the entire family and session.

Database migrations are embedded in the binary and run on startup. Public IDs use sortable, opaque ULIDs with resource prefixes.

## Configuration

`aegis.yaml` defines the desired state, supplemented by environment variables. At startup, it is validated and reconciled into the local database. `aegis apply` records the desired state locally for diff-oriented workflows.

## v0.1 boundaries

The v0.1 implementation provides a local identity and protocol loop. PostgreSQL, SMTP, admin auth, passkeys, MFA, social providers, webhooks, and distributed rate limiting are excluded for now. The data model and router leave room for these without splitting into premature microservices.
