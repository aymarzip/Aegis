# Quickstart

This walkthrough sets up a complete local Aegis instance and demonstrates an OpenID Connect login flow without any external dependencies.

## 1. Build

First, build the Console assets, then the Rust binary.

```bash
cd console
npm install
npm run build
cd ..

cargo build --release
```

The resulting `target/release/aegis` binary contains the server, schema migrations, management console, mailbox, and OAuth playground.

## 2. Initialize project

Initialize a new Aegis project with default settings:

```bash
./target/release/aegis init --name pulse --defaults
```

This generates `aegis.yaml`, `.env.example`, and `docker-compose.yml`. Validate your configuration:

```bash
./target/release/aegis validate
```

## 3. Start dev server

Start the development server:

```bash
./target/release/aegis dev
```

This creates a local SQLite database (`.aegis/aegis.db`) and signing keys (`.aegis/keys/signing-key.pem`). 

## 4. Create account

1. Go to [http://localhost:4000/auth/sign-up](http://localhost:4000/auth/sign-up).
2. Enter your details and sign up.
3. Open the [Mailbox](http://localhost:4000/mailbox) to view the verification email.
4. Click the verification link in the email.
5. Sign in to your account.

*(Note: No emails leave your machine in development mode.)*

## 5. Run OAuth flow

Open the [Playground](http://localhost:4000/playground) and click **Run OAuth flow**. 

The Playground will:
- Generate a PKCE verifier in the browser.
- Start the authorization code flow at `/oauth/authorize`.
- Exchange the code for tokens at `/oauth/token`.
- Display the decoded tokens and claims.

## 6. Integrate your own app

To integrate your own application, register its callback URL in your `aegis.yaml`, restart the server, and configure your OIDC client with:

```text
issuer:        http://localhost:4000
client_id:     app_web
response_type: code
PKCE:          S256
scope:         openid profile email offline_access
```

Use a standard OpenID Connect library in your application instead of verifying tokens manually.
