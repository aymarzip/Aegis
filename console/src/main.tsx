import React, { FormEvent, useEffect, useMemo, useState } from "react";
import { createRoot } from "react-dom/client";
import "./styles.css";

type Json = Record<string, unknown>;
type Dashboard = { project: string; environment: string; users: number; active_sessions: number; logins_24h: number; failed_logins_24h: number; security_events_24h: number; issuer: string };
type User = { id: string; email: string; display_name: string; email_verified: boolean; created_at: number; last_active?: number };
type Session = { id: string; email: string; display_name: string; application?: string; user_agent?: string; last_active: number; expires_at: number; revoked: boolean };
type Application = { id: string; name: string; client_id: string; application_type: string; redirect_uris: string[] };
type Mail = { id: string; to: string; subject: string; text: string; html: string; created_at: number };
type Audit = { id: string; user_id?: string; event: string; success: boolean; request_id: string; metadata: Json; created_at: number };
type Trace = { id: string; request_id: string; event: string; detail: Json; duration_ms: number; created_at: number };
type Tokens = { access_token: string; id_token: string; refresh_token: string; expires_in: number; scope: string };

const navigation = [
  ["Overview", "/console", "⌂"], ["Users", "/users", "◎"], ["Applications", "/applications", "◇"],
  ["Sessions", "/sessions", "◉"], ["Audit logs", "/audit", "≡"], ["Mailbox", "/mailbox", "✉"], ["Playground", "/playground", "↯"],
];

function useApi<T>(path: string, version = 0) {
  const [data, setData] = useState<T>();
  const [error, setError] = useState("");
  useEffect(() => {
    let active = true;
    fetch(path).then(async response => {
      if (!response.ok) throw new Error(errorMessage(await response.json()));
      return response.json() as Promise<T>;
    }).then(value => active && setData(value)).catch(reason => active && setError(String(reason.message || reason)));
    return () => { active = false; };
  }, [path, version]);
  return { data, error };
}

async function mutate(path: string, method: string, body?: unknown) {
  const response = await fetch(path, { method, headers: body ? { "content-type": "application/json" } : undefined, body: body ? JSON.stringify(body) : undefined });
  if (!response.ok) throw new Error(errorMessage(await response.json()));
  return response.status === 204 ? undefined : response.json();
}

function errorMessage(value: unknown): string {
  const body = value as { error?: { message?: string }, message?: string };
  return body?.error?.message || body?.message || "The request failed.";
}

function App() {
  const path = window.location.pathname;
  const { data: dashboard } = useApi<Dashboard>("/api/v1/dashboard");
  const title = navigation.find(item => item[1] === path)?.[0] || (path.startsWith("/playground") ? "Playground" : "Overview");
  return <div className="app-shell">
    <aside className="sidebar">
      <a className="logo" href="/console"><span>A</span><strong>AEGIS</strong></a>
      <div className="project-switcher"><div className="project-icon">{dashboard?.project?.[0]?.toUpperCase() || "A"}</div><div><strong>{dashboard?.project || "Loading…"}</strong><small>{dashboard?.environment || "Development"}</small></div><span>⌄</span></div>
      <nav>{navigation.map(([label, href, icon]) => <a key={href} className={(path === href || (href === "/playground" && path.startsWith(href))) ? "active" : ""} href={href}><i>{icon}</i>{label}{label === "Playground" && <em>DEV</em>}</a>)}</nav>
      <div className="sidebar-bottom"><a href="/.well-known/openid-configuration">↗ <span>OIDC discovery</span></a><a href="/health">○ <span>System health</span><b></b></a></div>
    </aside>
    <main className="main"><header><div><small>AEGIS / {title.toUpperCase()}</small><h1>{title}</h1></div><div className="header-actions"><span className="status"><b></b> All systems operational</span><a className="button secondary" href="/auth/sign-up">Create test user</a></div></header><View path={path} dashboard={dashboard} /></main>
  </div>;
}

function View({ path, dashboard }: { path: string; dashboard?: Dashboard }) {
  if (path === "/users") return <Users />;
  if (path === "/applications") return <Applications />;
  if (path === "/sessions") return <Sessions />;
  if (path === "/audit") return <AuditLog />;
  if (path === "/mailbox") return <Mailbox />;
  if (path.startsWith("/playground")) return <Playground dashboard={dashboard} />;
  return <Overview dashboard={dashboard} />;
}

function Overview({ dashboard }: { dashboard?: Dashboard }) {
  const { data: traces } = useApi<Trace[]>("/api/v1/traces?limit=8");
  const cards = [
    ["USERS", dashboard?.users, "Total identities"], ["ACTIVE SESSIONS", dashboard?.active_sessions, "Right now"],
    ["LOGINS / 24H", dashboard?.logins_24h, "Successful"], ["FAILED LOGINS", dashboard?.failed_logins_24h, "Last 24 hours"],
    ["SECURITY EVENTS", dashboard?.security_events_24h, "Needs attention"],
  ];
  return <div className="page"><section className="metric-grid">{cards.map(([label, value, note], index) => <article className={index === 4 && Number(value) > 0 ? "warning" : ""} key={String(label)}><small>{label}</small><strong>{value ?? "—"}</strong><span>{note}</span></article>)}</section>
    <section className="split"><div className="panel"><PanelTitle title="Authentication activity" meta="LIVE" /><div className="empty-chart"><div className="bars">{[20,35,28,50,42,76,64,88,69,80,55,73,91,70,82,62,87,94,76,90].map((height, i) => <i key={i} style={{height: `${height}%`}} />)}</div><span>Real activity appears as you run authentication flows.</span></div></div>
      <div className="panel"><PanelTitle title="Recent flow events" meta="TRACE" /><div className="event-list">{traces?.length ? traces.map(trace => <div key={trace.id}><span className="event-dot"></span><div><strong>{humanEvent(trace.event)}</strong><small>{trace.request_id}</small></div><time>{formatTime(trace.created_at)}</time></div>) : <Empty label="No authentication traces yet" action="Run a flow" href="/playground" />}</div></div></section>
    <section className="quick"><div><small>QUICK START</small><h2>Your issuer is ready</h2><p>Connect any standards-compliant OpenID Connect client.</p></div><code>{dashboard?.issuer || window.location.origin}<button onClick={() => navigator.clipboard.writeText(dashboard?.issuer || window.location.origin)}>Copy</button></code></section>
  </div>;
}

function Users() {
  const [query, setQuery] = useState("");
  const { data, error } = useApi<User[]>(`/api/v1/users?q=${encodeURIComponent(query)}`);
  return <div className="page"><Toolbar value={query} onChange={setQuery} placeholder="Search by email or name" action={<a className="button" href="/auth/sign-up">New user</a>} /><div className="panel table-panel"><table><thead><tr><th>User</th><th>Status</th><th>Security</th><th>Created</th><th>Last active</th></tr></thead><tbody>{data?.map(user => <tr key={user.id}><td><div className="identity"><span>{initials(user.display_name)}</span><div><strong>{user.display_name}</strong><small>{user.email}</small></div></div></td><td><Badge ok={user.email_verified}>{user.email_verified ? "Verified" : "Pending"}</Badge></td><td className="muted">Password</td><td>{formatDate(user.created_at)}</td><td>{user.last_active ? relative(user.last_active) : "Never"}</td></tr>)}</tbody></table>{error && <ErrorBox message={error} />}{data?.length === 0 && <Empty label="No users found" action="Create one" href="/auth/sign-up" />}</div></div>;
}

function Sessions() {
  const [version, setVersion] = useState(0);
  const { data, error } = useApi<Session[]>("/api/v1/sessions", version);
  async function revoke(id: string) { await mutate(`/api/v1/sessions/${id}`, "DELETE"); setVersion(value => value + 1); }
  return <div className="page"><div className="page-intro"><p>Inspect every device and application session. Revocation also invalidates its refresh-token family.</p></div><div className="panel table-panel"><table><thead><tr><th>Identity</th><th>Application</th><th>Device</th><th>Last active</th><th>Status</th><th></th></tr></thead><tbody>{data?.map(session => <tr key={session.id}><td><div><strong>{session.display_name}</strong><small className="block">{session.email}</small></div></td><td>{session.application || "Hosted login"}</td><td className="muted">{session.user_agent || "Unknown device"}</td><td>{relative(session.last_active)}</td><td><Badge ok={!session.revoked}>{session.revoked ? "Revoked" : "Active"}</Badge></td><td>{!session.revoked && <button className="text-button danger" onClick={() => revoke(session.id)}>Revoke</button>}</td></tr>)}</tbody></table>{error && <ErrorBox message={error} />}</div></div>;
}

function Applications() {
  const [version, setVersion] = useState(0); const [open, setOpen] = useState(false); const [error, setError] = useState("");
  const { data } = useApi<Application[]>("/api/v1/applications", version);
  async function create(event: FormEvent<HTMLFormElement>) { event.preventDefault(); const form = new FormData(event.currentTarget); try { await mutate("/api/v1/applications", "POST", { name: form.get("name"), application_type: form.get("type"), redirect_uris: [form.get("redirect")] }); setOpen(false); setVersion(v => v + 1); } catch (reason) { setError(String((reason as Error).message)); } }
  return <div className="page"><div className="page-intro row"><p>OAuth clients with exact redirect URI matching and mandatory PKCE.</p><button className="button" onClick={() => setOpen(!open)}>New application</button></div>{open && <form className="inline-form panel" onSubmit={create}><label>Name<input name="name" required placeholder="Pulse" /></label><label>Type<select name="type"><option value="web">Web</option><option value="spa">SPA</option><option value="mobile">Mobile</option></select></label><label>Redirect URI<input name="redirect" type="url" required placeholder="http://localhost:3000/auth/callback" /></label><button className="button">Create</button>{error && <ErrorBox message={error} />}</form>}<div className="card-list">{data?.map(app => <article className="panel app-card" key={app.id}><div className="app-icon">◇</div><div><h3>{app.name}</h3><Badge ok>{app.application_type.toUpperCase()}</Badge></div><dl><dt>CLIENT ID</dt><dd><code>{app.client_id}</code></dd><dt>REDIRECT URI</dt><dd>{app.redirect_uris.join(", ")}</dd></dl></article>)}</div></div>;
}

function AuditLog() {
  const [event, setEvent] = useState(""); const { data, error } = useApi<Audit[]>(`/api/v1/audit?event=${encodeURIComponent(event)}`);
  return <div className="page"><Toolbar value={event} onChange={setEvent} placeholder="Filter event name" /><div className="panel table-panel"><table><thead><tr><th>Event</th><th>Result</th><th>User</th><th>Request ID</th><th>Time</th></tr></thead><tbody>{data?.map(item => <tr key={item.id}><td><code>{item.event}</code></td><td><Badge ok={item.success}>{item.success ? "Success" : "Failed"}</Badge></td><td className="muted mono">{item.user_id || "—"}</td><td className="mono muted">{item.request_id}</td><td>{relative(item.created_at)}</td></tr>)}</tbody></table>{error && <ErrorBox message={error} />}</div></div>;
}

function Mailbox() {
  const { data, error } = useApi<Mail[]>("/api/v1/mailbox"); const [selected, setSelected] = useState<string>(); const active = data?.find(mail => mail.id === selected) || data?.[0];
  return <div className="page mailbox"><div className="mail-list panel"><PanelTitle title="Development mailbox" meta={`${data?.length || 0} MESSAGES`} />{data?.map(mail => <button key={mail.id} className={active?.id === mail.id ? "active" : ""} onClick={() => setSelected(mail.id)}><span className="mail-icon">✉</span><div><strong>{mail.subject}</strong><small>to: {mail.to}</small></div><time>{formatTime(mail.created_at)}</time></button>)}{data?.length === 0 && <Empty label="No messages yet" action="Create test user" href="/auth/sign-up" />}{error && <ErrorBox message={error} />}</div><div className="mail-preview panel">{active ? <><header><small>TO {active.to}</small><h2>{active.subject}</h2><time>{formatDate(active.created_at)}</time></header><iframe sandbox="allow-top-navigation-by-user-activation" title={active.subject} srcDoc={active.html} /></> : <Empty label="Select a message" />}</div></div>;
}

function Playground({ dashboard }: { dashboard?: Dashboard }) {
  const [tokens, setTokens] = useState<Tokens | undefined>(() => loadTokens());
  const [error, setError] = useState(""); const [notice, setNotice] = useState(""); const [requestId, setRequestId] = useState(sessionStorage.getItem("aegis_request_id") || "");
  const { data: traces } = useApi<Trace[]>(`/api/v1/traces?request_id=${encodeURIComponent(requestId)}`, tokens ? 1 : 0);
  useEffect(() => {
    if (!window.location.pathname.endsWith("/callback")) return;
    const params = new URLSearchParams(location.search); const code = params.get("code"); const verifier = sessionStorage.getItem("aegis_pkce_verifier"); const expectedState = sessionStorage.getItem("aegis_oauth_state");
    const trace = params.get("aegis_request_id") || ""; setRequestId(trace); sessionStorage.setItem("aegis_request_id", trace);
    if (!code || !verifier) { setError("The callback is missing an authorization code or PKCE verifier."); return; }
    if (!expectedState || params.get("state") !== expectedState) { setError("OAuth state validation failed. Start a new flow."); return; }
    const body = new URLSearchParams({ grant_type: "authorization_code", code, client_id: "app_web", redirect_uri: `${location.origin}/playground/callback`, code_verifier: verifier });
    fetch("/oauth/token", { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body }).then(async response => { const value = await response.json(); if (!response.ok) throw new Error(errorMessage(value)); return value as Tokens; }).then(value => { saveTokens(value); setTokens(value); history.replaceState({}, "", "/playground"); }).catch(reason => setError(String(reason.message || reason)));
  }, []);
  async function start() { const verifier = randomBase64(48); const state = randomBase64(16); const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier)); const challenge = toBase64Url(new Uint8Array(digest)); sessionStorage.setItem("aegis_pkce_verifier", verifier); sessionStorage.setItem("aegis_oauth_state", state); const params = new URLSearchParams({ response_type: "code", client_id: "app_web", redirect_uri: `${location.origin}/playground/callback`, scope: "openid profile email offline_access", state, nonce: randomBase64(16), code_challenge: challenge, code_challenge_method: "S256" }); location.href = `/oauth/authorize?${params}`; }
  async function refresh(replay = false) { if (!tokens) return; const old = tokens.refresh_token; const body = new URLSearchParams({ grant_type: "refresh_token", client_id: "app_web", refresh_token: old }); const response = await fetch("/oauth/token", { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body }); const value = await response.json(); if (!response.ok) { setError(errorMessage(value)); if (replay) setNotice("SECURITY EVENT · refresh_token_reuse_detected · token family revoked"); return; } saveTokens(value as Tokens); setTokens(value as Tokens); setNotice("Tokens rotated. The previous refresh token is now invalid."); if (replay) { const replayResponse = await fetch("/oauth/token", { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body }); const replayValue = await replayResponse.json(); setError(errorMessage(replayValue)); setNotice("SECURITY EVENT · refresh_token_reuse_detected · token family revoked"); } }
  async function revoke() { if (!tokens) return; const body = new URLSearchParams({ token: tokens.refresh_token, client_id: "app_web" }); await fetch("/oauth/revoke", { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body }); localStorage.removeItem("aegis_tokens"); setTokens(undefined); setNotice("Session and refresh-token family revoked."); }
  return <div className="page playground"><section className="play-hero"><div><small>AUTH PLAYGROUND / OAUTH 2.0</small><h2>See every step,<br />not just the result.</h2><p>Run Authorization Code + PKCE against this live Aegis instance.</p></div><button className="button large" onClick={start}>Run OAuth flow <span>↗</span></button></section>{error && <ErrorBox message={error} />}{notice && <div className="security-notice">↯ {notice}</div>}<section className="flow panel"><PanelTitle title={requestId ? `Authentication ${requestId}` : "OAuth trace"} meta={tokens ? "COMPLETE" : "READY"} /><div className="flow-line">{["Browser", "Authorize", "Authentication", "Authorization code", "Token exchange", "Application"].map((step, index) => <React.Fragment key={step}><div className={tokens || index < 1 ? "complete" : ""}><span>{tokens || index < 1 ? "✓" : index + 1}</span><strong>{step}</strong><small>{flowMeta(index, traces)}</small></div>{index < 5 && <i>→</i>}</React.Fragment>)}</div></section><section className="split"><TokenPanel title="ID token" token={tokens?.id_token} /><TokenPanel title="Access token" token={tokens?.access_token} /></section><section className="split"><div className="panel controls"><PanelTitle title="Session controls" meta="SECURITY SIMULATOR" /><button disabled={!tokens} onClick={() => refresh(false)}>Rotate refresh token <span>↻</span></button><button disabled={!tokens} onClick={() => refresh(true)}>Replay refresh token <span>⚠</span></button><button disabled={!tokens} onClick={revoke}>Revoke current session <span>×</span></button></div><div className="panel trace-details"><PanelTitle title="Trace events" meta={requestId || "NO REQUEST"} />{traces?.slice().reverse().map(trace => <details key={trace.id}><summary><Badge ok>{trace.duration_ms}ms</Badge> {humanEvent(trace.event)}</summary><pre>{JSON.stringify(trace.detail, null, 2)}</pre></details>)}</div></section><p className="issuer">ISSUER <code>{dashboard?.issuer || location.origin}</code> · CLIENT <code>app_web</code> · PKCE <code>S256</code></p></div>;
}

function TokenPanel({ title, token }: { title: string; token?: string }) { const claims = useMemo(() => decodeJwt(token), [token]); return <div className="panel token"><PanelTitle title={title} meta={token ? "RS256" : "WAITING"} />{claims ? <div className="claims">{Object.entries(claims).map(([key, value]) => <div key={key}><small>{key}</small><code>{typeof value === "string" ? value : JSON.stringify(value)}</code></div>)}</div> : <Empty label={`Run the flow to inspect the ${title.toLowerCase()}`} />}</div>; }
function PanelTitle({ title, meta }: { title: string; meta: string }) { return <div className="panel-title"><h3>{title}</h3><span>{meta}</span></div>; }
function Toolbar({ value, onChange, placeholder, action }: { value: string; onChange: (value: string) => void; placeholder: string; action?: React.ReactNode }) { return <div className="toolbar"><label className="search">⌕<input value={value} onChange={event => onChange(event.target.value)} placeholder={placeholder} /></label>{action}</div>; }
function Badge({ children, ok = false }: { children: React.ReactNode; ok?: boolean }) { return <span className={`badge ${ok ? "ok" : "pending"}`}>{children}</span>; }
function Empty({ label, action, href }: { label: string; action?: string; href?: string }) { return <div className="empty"><span>⌁</span><p>{label}</p>{action && <a href={href}>{action} →</a>}</div>; }
function ErrorBox({ message }: { message: string }) { return <div className="error-box"><strong>Couldn’t complete the request</strong><span>{message}</span></div>; }
function formatTime(value: number) { return new Date(value * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" }); }
function formatDate(value: number) { return new Date(value * 1000).toLocaleDateString([], { day: "2-digit", month: "short", year: "numeric" }); }
function relative(value: number) { const seconds = Math.max(0, Math.floor(Date.now() / 1000 - value)); if (seconds < 60) return `${seconds}s ago`; if (seconds < 3600) return `${Math.floor(seconds / 60)}m ago`; if (seconds < 86400) return `${Math.floor(seconds / 3600)}h ago`; return `${Math.floor(seconds / 86400)}d ago`; }
function initials(name: string) { return name.split(/\s+/).map(value => value[0]).join("").slice(0, 2).toUpperCase(); }
function humanEvent(value: string) { return value.split(/[._]/).map(word => word[0]?.toUpperCase() + word.slice(1)).join(" "); }
function flowMeta(index: number, traces?: Trace[]) { const names = ["GET /authorize", "client + redirect", "session cookie", "single-use · 5m", "POST /token", "tokens + session"]; const trace = traces?.find(item => ["authorization.request", "client.validated", "user.authenticated", "authorization_code.issued", "code.exchanged", "session.created"][index] === item.event); return trace ? `${trace.duration_ms}ms` : names[index]; }
function randomBase64(bytes: number) { return toBase64Url(crypto.getRandomValues(new Uint8Array(bytes))); }
function toBase64Url(bytes: Uint8Array) { let binary = ""; bytes.forEach(byte => binary += String.fromCharCode(byte)); return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""); }
function decodeJwt(token?: string): Json | undefined { try { if (!token) return; const part = token.split(".")[1].replace(/-/g, "+").replace(/_/g, "/"); return JSON.parse(atob(part)) as Json; } catch { return; } }
function loadTokens(): Tokens | undefined { try { const value = localStorage.getItem("aegis_tokens"); return value ? JSON.parse(value) as Tokens : undefined; } catch { return; } }
function saveTokens(tokens: Tokens) { localStorage.setItem("aegis_tokens", JSON.stringify(tokens)); }

createRoot(document.getElementById("root")!).render(<React.StrictMode><App /></React.StrictMode>);
