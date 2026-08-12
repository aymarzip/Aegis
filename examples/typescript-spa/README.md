# TypeScript SPA integration

The Aegis Playground is the runnable TypeScript SPA example. You can find it at `/playground` in the console, with source code in [`console/src/main.tsx`](../../console/src/main.tsx) under the `Playground` component.

The authentication flow works like this:

1. Generate a 48-byte verifier and S256 challenge using Web Crypto.
2. Save the verifier and state in session storage.
3. Redirect the user to `/oauth/authorize`.
4. Verify the returned state in your application callback.
5. Exchange the code, client ID, exact redirect URI, and verifier at `/oauth/token`.
6. Use the returned access token as a Bearer credential for API requests.
7. Rotate refresh tokens by replacing the old value atomically.

For a production SPA, use a backend-for-frontend (BFF) architecture. Refresh tokens should be kept in secure, HttpOnly cookies outside of JavaScript access.
