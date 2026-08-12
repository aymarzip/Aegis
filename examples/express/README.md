# Express integration

Use any maintained OpenID Connect relying-party library. Point the discovery URL to your Aegis instance:

```text
http://localhost:4000/.well-known/openid-configuration
```

Set `client_id=app_web`. Enable the Authorization Code flow and S256 PKCE. Make sure your callback URL exactly matches the one registered in `aegis.yaml`.

Store user sessions in an `HttpOnly`, `Secure`, `SameSite` cookie. Do not use the access token directly as the session cookie.
