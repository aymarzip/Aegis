# `@aegis/auth`

Small browser helpers for Aegis Authorization Code + PKCE flow.

This package is a demo client to show the required wire protocol. It does not verify ID token signatures. Use a standard, maintained OIDC client library for production integrations.

## Usage

```typescript
import { Auth } from "@aegis/auth";

const auth = new Auth({
  issuer: "http://localhost:4000",
  clientId: "app_web",
  redirectUri: "http://localhost:3000/auth/callback",
});

const request = await auth.authorizationRequest();

sessionStorage.setItem("pkce_verifier", request.verifier);
sessionStorage.setItem("oauth_state", request.state);

location.assign(request.url);
```

When handling the callback, validate the `state` parameter before calling `exchangeCode`.

Never store production refresh tokens in browser local storage.
