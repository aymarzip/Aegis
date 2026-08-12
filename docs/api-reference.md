# API reference

Base URL: `/api/v1`. JSON errors use a standard envelope:

```json
{
  "error": {
    "code": "invalid_redirect_uri",
    "message": "Redirect URI is not registered.",
    "request_id": "req_01..."
  }
}
```

## Identity API

| Method | Path | Purpose |
|---|---|---|
| `POST` | `/api/v1/auth/register` | Create an unverified email/password identity. |
| `POST` | `/api/v1/auth/login` | Verify credentials and create a hosted session cookie. |
| `POST` | `/api/v1/auth/logout` | Revoke the current cookie session. |
| `POST` | `/api/v1/auth/logout-all` | Revoke all sessions and refresh tokens. |
| `POST` | `/api/v1/auth/change-password` | Change password and revoke other sessions. |
| `GET` | `/api/v1/auth/me` | Resolve the current cookie session. |
| `POST` | `/api/v1/auth/forgot-password` | Send a non-enumerating reset response. |
| `POST` | `/api/v1/auth/reset-password` | Consume a one-time reset token and revoke sessions. |

Registration request:

```json
{
  "email": "aymar@example.com",
  "password": "at-least-ten-characters",
  "display_name": "Aymar"
}
```

## Management API

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/api/v1/dashboard` | Real user/session/login/security counters. |
| `GET` | `/api/v1/users?q=` | Search identities. |
| `GET` | `/api/v1/sessions` | List sessions. |
| `DELETE`| `/api/v1/sessions/{id}` | Revoke session and its refresh tokens. |
| `GET`/`POST` | `/api/v1/applications` | List or create OAuth applications. |
| `GET` | `/api/v1/audit?event=` | Filter the audit stream. |
| `GET` | `/api/v1/mailbox` | Development email inbox. |
| `GET` | `/api/v1/traces?request_id=` | Redacted development authentication traces. |

*Note: Management and development endpoints are only open in `aegis dev`. Under `aegis serve`, they fail closed until admin auth is shipped.*

## OAuth and OpenID Connect

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/.well-known/openid-configuration` | OIDC discovery |
| `GET` | `/.well-known/jwks.json` | Public signing keys |
| `GET` | `/oauth/authorize` | Authorization endpoint |
| `POST` | `/oauth/token` | Token issuance |
| `GET` | `/oauth/userinfo` | OIDC user info |
| `POST` | `/oauth/revoke` | Token revocation |

*Note: Authorization supports only `response_type=code` and requires PKCE (`code_challenge_method=S256`). Public clients use `token_endpoint_auth_method=none`.*

## Error codes

| Code | Meaning |
|---|---|
| `account_exists` | Registration email already belongs to an identity. |
| `email_not_verified` | Hosted login requires email verification. |
| `invalid_client` | OAuth client ID is unknown. |
| `invalid_redirect_uri` | URI is not an exact registered value. |
| `invalid_pkce` | S256 challenge is absent or malformed. |
| `invalid_grant` | Code/refresh token is expired, used, revoked, or incorrectly bound. |
| `refresh_token_reuse_detected`| A used refresh token was replayed and its family was revoked. |
| `login_rate_limited` | Per-identity development login threshold was exceeded. |
| `csrf_failed` | Hosted form cookie and submitted token do not match. |
