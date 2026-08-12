# Next.js integration

Configure your preferred OIDC library with these environment variables:

```env
AUTH_ISSUER=http://localhost:4000
AUTH_CLIENT_ID=app_web
AUTH_REDIRECT_URI=http://localhost:3000/api/auth/callback/aegis
```

Register this exact redirect URI in your `aegis.yaml`.

Use the Authorization Code flow with S256 PKCE. Request the scopes: `openid profile email offline_access`.

Store refresh tokens in your server-side session. Do not expose them to client components.
