export interface AegisAuthOptions {
  issuer: string;
  clientId: string;
  redirectUri: string;
  scopes?: string[];
}

export interface TokenSet {
  token_type: "Bearer";
  access_token: string;
  id_token: string;
  refresh_token: string;
  expires_in: number;
  scope: string;
}

export interface AuthorizationRequest {
  url: string;
  verifier: string;
  state: string;
}

export class Auth {
  readonly issuer: string;
  readonly clientId: string;
  readonly redirectUri: string;
  readonly scopes: string[];

  constructor(options: AegisAuthOptions) {
    this.issuer = options.issuer.replace(/\/$/, "");
    this.clientId = options.clientId;
    this.redirectUri = options.redirectUri;
    this.scopes = options.scopes ?? ["openid", "profile", "email", "offline_access"];
  }

  async authorizationRequest(): Promise<AuthorizationRequest> {
    const verifier = randomBase64Url(48);
    const state = randomBase64Url(24);
    const nonce = randomBase64Url(24);
    const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
    const challenge = base64Url(new Uint8Array(digest));
    const params = new URLSearchParams({
      response_type: "code",
      client_id: this.clientId,
      redirect_uri: this.redirectUri,
      scope: this.scopes.join(" "),
      state,
      nonce,
      code_challenge: challenge,
      code_challenge_method: "S256",
    });
    return { url: `${this.issuer}/oauth/authorize?${params}`, verifier, state };
  }

  exchangeCode(code: string, verifier: string): Promise<TokenSet> {
    return this.token({
      grant_type: "authorization_code",
      code,
      client_id: this.clientId,
      redirect_uri: this.redirectUri,
      code_verifier: verifier,
    });
  }

  refresh(refreshToken: string): Promise<TokenSet> {
    return this.token({
      grant_type: "refresh_token",
      client_id: this.clientId,
      refresh_token: refreshToken,
    });
  }

  async revoke(token: string): Promise<void> {
    const response = await fetch(`${this.issuer}/oauth/revoke`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ token, client_id: this.clientId }),
    });
    if (!response.ok) throw await protocolError(response);
  }

  private async token(values: Record<string, string>): Promise<TokenSet> {
    const response = await fetch(`${this.issuer}/oauth/token`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams(values),
    });
    if (!response.ok) throw await protocolError(response);
    return response.json() as Promise<TokenSet>;
  }
}

function randomBase64Url(bytes: number): string {
  return base64Url(crypto.getRandomValues(new Uint8Array(bytes)));
}

function base64Url(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

async function protocolError(response: Response): Promise<Error> {
  const body = await response.json().catch(() => ({})) as { error?: { code?: string; message?: string } };
  const error = new Error(body.error?.message ?? `Aegis returned HTTP ${response.status}`);
  error.name = body.error?.code ?? "aegis_error";
  return error;
}

