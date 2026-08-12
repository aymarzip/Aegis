import { createHash, randomBytes } from "node:crypto";
import { createServer } from "node:http";

const issuer = (process.env.AEGIS_ISSUER || "http://localhost:4000").replace(/\/$/, "");
const baseUrl = process.env.PULSE_URL || "http://localhost:3000";
const clientId = process.env.AEGIS_CLIENT_ID || "app_pulse";
const sessions = new Map();

createServer(async (request, response) => {
  try {
    const url = new URL(request.url, baseUrl);
    if (url.pathname === "/login") return login(response);
    if (url.pathname === "/auth/callback") return callback(request, url, response);
    if (url.pathname === "/logout") return logout(request, response);
    if (url.pathname === "/") return home(request, response);
    send(response, 404, page("Not found", "<p>This route does not exist.</p>"));
  } catch (error) {
    console.error(error instanceof Error ? error.message : error);
    send(response, 500, page("Couldn’t continue", `<p>${escape(error instanceof Error ? error.message : "Unexpected error")}</p><a class="button" href="/">Back to Pulse</a>`));
  }
}).listen(3000, "127.0.0.1", () => {
  console.log(`Pulse demo  ${baseUrl}`);
  console.log(`Aegis issuer ${issuer}`);
});

function login(response) {
  const verifier = token(48);
  const state = token(24);
  const nonce = token(24);
  const transaction = token(24);
  sessions.set(`tx:${transaction}`, { verifier, state, createdAt: Date.now() });
  const challenge = createHash("sha256").update(verifier).digest("base64url");
  const params = new URLSearchParams({
    response_type: "code",
    client_id: clientId,
    redirect_uri: `${baseUrl}/auth/callback`,
    scope: "openid profile email offline_access",
    state,
    nonce,
    code_challenge: challenge,
    code_challenge_method: "S256",
  });
  response.writeHead(302, {
    location: `${issuer}/oauth/authorize?${params}`,
    "set-cookie": cookie("pulse_tx", transaction, 600),
    "cache-control": "no-store",
  }).end();
}

async function callback(request, url, response) {
  const transaction = cookieValue(request.headers, "pulse_tx");
  const key = transaction && `tx:${transaction}`;
  const tx = key && sessions.get(key);
  if (!tx || tx.state !== url.searchParams.get("state") || !url.searchParams.get("code")) throw new Error("OAuth callback state is invalid or expired.");
  if (Date.now() - tx.createdAt > 10 * 60_000) throw new Error("OAuth transaction expired.");
  sessions.delete(key);
  const body = new URLSearchParams({
    grant_type: "authorization_code",
    code: url.searchParams.get("code"),
    client_id: clientId,
    redirect_uri: `${baseUrl}/auth/callback`,
    code_verifier: tx.verifier,
  });
  const tokenResponse = await fetch(`${issuer}/oauth/token`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body,
  });
  const tokens = await tokenResponse.json();
  if (!tokenResponse.ok) throw new Error(tokens?.error?.message || "Token exchange failed.");
  const sessionId = token(32);
  sessions.set(`session:${sessionId}`, tokens);
  response.writeHead(302, {
    location: "/",
    "set-cookie": [cookie("pulse_session", sessionId, 86400), cookie("pulse_tx", "", 0)],
    "cache-control": "no-store",
  }).end();
}

async function home(request, response) {
  const id = cookieValue(request.headers, "pulse_session");
  const tokens = id && sessions.get(`session:${id}`);
  if (!tokens) {
    return send(response, 200, page("A calmer place for your work.", `<p>Pulse is a tiny real application. It stores no passwords—identity comes from Aegis over OpenID Connect.</p><a class="button" href="/login">Continue with Aegis <span>→</span></a>`));
  }
  const userResponse = await fetch(`${issuer}/oauth/userinfo`, { headers: { authorization: `Bearer ${tokens.access_token}` } });
  if (!userResponse.ok) {
    sessions.delete(`session:${id}`);
    return redirect(response, "/login", cookie("pulse_session", "", 0));
  }
  const user = await userResponse.json();
  send(response, 200, page(`Welcome, ${escape(user.email)}`, `<p>Your Pulse workspace trusts Aegis subject <code>${escape(user.sub)}</code>. Revoke this session in Aegis Console, then refresh this page.</p><div class="workspace"><small>YOUR WORKSPACE</small><h2>Everything important,<br>in one quiet view.</h2><div class="cards"><i></i><i></i><i></i></div></div><a class="link" href="${issuer}/console">Open Aegis session manager ↗</a><a class="link danger" href="/logout">Sign out</a>`));
}

async function logout(request, response) {
  const id = cookieValue(request.headers, "pulse_session");
  const tokens = id && sessions.get(`session:${id}`);
  if (tokens) {
    await fetch(`${issuer}/oauth/revoke`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ token: tokens.refresh_token, client_id: clientId }),
    });
    sessions.delete(`session:${id}`);
  }
  redirect(response, "/", cookie("pulse_session", "", 0));
}

function cookieValue(headers, name) {
  return (headers.cookie || "").split(";").map(value => value.trim().split("=")).find(([key]) => key === name)?.[1];
}
function cookie(name, value, age) { return `${name}=${value}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${age}`; }
function token(bytes) { return randomBytes(bytes).toString("base64url"); }
function redirect(response, location, setCookie) { response.writeHead(302, { location, "set-cookie": setCookie, "cache-control": "no-store" }).end(); }
function send(response, status, body) { response.writeHead(status, { "content-type": "text/html; charset=utf-8", "content-security-policy": "default-src 'self'; style-src 'unsafe-inline'; frame-ancestors 'none'", "x-content-type-options": "nosniff", "cache-control": "no-store" }).end(body); }
function escape(value) { return String(value).replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;").replaceAll('"', "&quot;"); }
function page(title, body) { return `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>Pulse</title><style>*{box-sizing:border-box}body{margin:0;background:#f3f0e9;color:#181816;font-family:Inter,system-ui,sans-serif;min-height:100vh;padding:7vw}main{max-width:820px;margin:auto}nav{display:flex;justify-content:space-between;border-bottom:1px solid #b9b4aa;padding-bottom:22px;margin-bottom:12vh;font-weight:700;letter-spacing:.12em}.dot{width:12px;height:12px;border-radius:50%;background:#e55b3c;display:inline-block;margin-right:9px}h1{font-size:clamp(42px,7vw,82px);line-height:.95;letter-spacing:-.06em;max-width:780px;margin:0 0 32px}p{color:#625f59;line-height:1.7;max-width:600px}.button{display:flex;justify-content:space-between;background:#181816;color:white;padding:17px 20px;max-width:270px;margin-top:36px;text-decoration:none;border-radius:4px;font-weight:700}.workspace{background:#d9dfd3;margin:55px 0 25px;padding:38px}.workspace h2{font-size:36px;letter-spacing:-.04em}.workspace small{font:11px monospace}.cards{display:grid;grid-template-columns:repeat(3,1fr);gap:12px}.cards i{height:75px;background:#f1f0e8;border-radius:3px}.link{display:inline-block;margin-right:25px;color:#181816;font-weight:600}.danger{color:#a33}code{background:#e4e0d8;padding:3px 5px}</style></head><body><main><nav><span><i class="dot"></i>PULSE</span><small>OIDC BY AEGIS</small></nav><h1>${title}</h1>${body}</main></body></html>`; }
