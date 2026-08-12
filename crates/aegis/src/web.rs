use axum::{
    Form,
    extract::{Query, State},
    http::{
        HeaderMap, HeaderValue, StatusCode, Uri,
        header::{CONTENT_TYPE, SET_COOKIE},
    },
    response::{Html, IntoResponse, Redirect, Response},
};
use rust_embed::RustEmbed;
use serde::Deserialize;

use crate::{
    auth::{self, RegisterInput},
    error::{AppError, AppResult},
    ids,
    security::{constant_time_eq, cookie_value, random_token},
    state::AppState,
};

const CSRF_COOKIE: &str = "aegis_csrf";

#[derive(RustEmbed)]
#[folder = "../../console/dist"]
struct ConsoleAssets;

#[derive(Debug, Default, Deserialize)]
pub struct ReturnQuery {
    pub return_to: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct TokenQuery {
    pub token: String,
}

#[derive(Debug, Deserialize)]
pub struct LoginForm {
    email: String,
    password: String,
    csrf: String,
    return_to: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct RegisterForm {
    email: String,
    password: String,
    display_name: String,
    csrf: String,
    return_to: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct ForgotForm {
    email: String,
    csrf: String,
}

#[derive(Debug, Deserialize)]
pub struct ResetForm {
    token: String,
    password: String,
    csrf: String,
}

pub async fn root() -> Redirect {
    Redirect::temporary("/console")
}

pub async fn sign_in_page(
    State(state): State<AppState>,
    Query(query): Query<ReturnQuery>,
) -> Response {
    page_response(
        auth_page(&state, "sign-in", query.return_to.as_deref(), None, None),
        &random_token(24),
        StatusCode::OK,
    )
}

pub async fn sign_up_page(
    State(state): State<AppState>,
    Query(query): Query<ReturnQuery>,
) -> Response {
    page_response(
        auth_page(&state, "sign-up", query.return_to.as_deref(), None, None),
        &random_token(24),
        StatusCode::OK,
    )
}

pub async fn forgot_page(State(state): State<AppState>) -> Response {
    page_response(
        auth_page(&state, "forgot", None, None, None),
        &random_token(24),
        StatusCode::OK,
    )
}

pub async fn sign_in(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<LoginForm>,
) -> AppResult<Response> {
    verify_csrf(&headers, &form.csrf)?;
    let request_id = ids::new("req");
    let user_agent = headers
        .get("user-agent")
        .and_then(|value| value.to_str().ok());
    match auth::login_user(&state, &form.email, &form.password, user_agent, &request_id).await {
        Ok((_, session)) => {
            let destination = safe_return_to(form.return_to.as_deref()).unwrap_or("/console");
            let mut response = Redirect::to(destination).into_response();
            response.headers_mut().append(
                SET_COOKIE,
                HeaderValue::from_str(&auth::session_cookie(
                    &state,
                    &session.token,
                    session.expires_at,
                ))
                .map_err(|_| {
                    AppError::bad_request("invalid_cookie", "Could not create the session cookie.")
                })?,
            );
            Ok(response)
        }
        Err(error) => {
            let csrf = random_token(24);
            Ok(page_response(
                auth_page(
                    &state,
                    "sign-in",
                    form.return_to.as_deref(),
                    Some(&form.email),
                    Some(&error.to_string()),
                ),
                &csrf,
                error.status,
            ))
        }
    }
}

pub async fn sign_up(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<RegisterForm>,
) -> AppResult<Response> {
    verify_csrf(&headers, &form.csrf)?;
    let request_id = ids::new("req");
    let input = RegisterInput {
        email: form.email.clone(),
        password: form.password,
        display_name: Some(form.display_name),
    };
    match auth::register_user(&state, input, &request_id).await {
        Ok(_) => Ok(Html(message_page(
            &state,
            "Check your inbox",
            "We sent a verification link to the development mailbox.",
            "/mailbox",
            "Open mailbox",
        ))
        .into_response()),
        Err(error) => {
            let csrf = random_token(24);
            Ok(page_response(
                auth_page(
                    &state,
                    "sign-up",
                    form.return_to.as_deref(),
                    Some(&form.email),
                    Some(&error.to_string()),
                ),
                &csrf,
                error.status,
            ))
        }
    }
}

pub async fn forgot(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<ForgotForm>,
) -> AppResult<Response> {
    verify_csrf(&headers, &form.csrf)?;
    auth::request_password_reset(&state, &form.email, &ids::new("req")).await?;
    Ok(Html(message_page(
        &state,
        "Check your inbox",
        "If that account exists, a password reset link is waiting in the development mailbox.",
        "/mailbox",
        "Open mailbox",
    ))
    .into_response())
}

pub async fn verify_page(
    State(state): State<AppState>,
    Query(query): Query<TokenQuery>,
) -> Response {
    match auth::verify_email(&state, &query.token, &ids::new("req")).await {
        Ok(()) => Html(message_page(
            &state,
            "Email verified",
            "Your account is ready. You can sign in now.",
            "/auth/sign-in",
            "Continue to sign in",
        ))
        .into_response(),
        Err(error) => (
            error.status,
            Html(message_page(
                &state,
                "Link unavailable",
                &error.to_string(),
                "/auth/sign-in",
                "Back to sign in",
            )),
        )
            .into_response(),
    }
}

pub async fn reset_page(
    State(state): State<AppState>,
    Query(query): Query<TokenQuery>,
) -> Response {
    let csrf = random_token(24);
    page_response(
        auth_page(&state, "reset", Some(&query.token), None, None),
        &csrf,
        StatusCode::OK,
    )
}

pub async fn reset(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<ResetForm>,
) -> AppResult<Response> {
    verify_csrf(&headers, &form.csrf)?;
    match auth::reset_password(&state, &form.token, &form.password, &ids::new("req")).await {
        Ok(()) => Ok(Html(message_page(
            &state,
            "Password changed",
            "All existing sessions were revoked. Sign in with your new password.",
            "/auth/sign-in",
            "Continue to sign in",
        ))
        .into_response()),
        Err(error) => {
            let csrf = random_token(24);
            Ok(page_response(
                auth_page(
                    &state,
                    "reset",
                    Some(&form.token),
                    None,
                    Some(&error.to_string()),
                ),
                &csrf,
                error.status,
            ))
        }
    }
}

pub async fn static_asset(uri: Uri) -> Response {
    let path = uri.path().trim_start_matches('/');
    let asset_path = if path.is_empty()
        || matches!(
            path,
            "console"
                | "mailbox"
                | "playground"
                | "playground/callback"
                | "users"
                | "sessions"
                | "applications"
                | "audit"
        ) {
        "index.html"
    } else {
        path
    };
    match ConsoleAssets::get(asset_path) {
        Some(asset) => {
            let mime = mime_guess::from_path(asset_path).first_or_octet_stream();
            ([(CONTENT_TYPE, mime.as_ref())], asset.data).into_response()
        }
        None if !path.contains('.') => match ConsoleAssets::get("index.html") {
            Some(index) => {
                ([(CONTENT_TYPE, "text/html; charset=utf-8")], index.data).into_response()
            }
            None => (StatusCode::NOT_FOUND, "Console assets are not available.").into_response(),
        },
        None => (StatusCode::NOT_FOUND, "Not found").into_response(),
    }
}

fn page_response(mut html: String, csrf: &str, status: StatusCode) -> Response {
    html = html.replace("{{CSRF}}", csrf);
    let mut response = (status, Html(html)).into_response();
    response.headers_mut().append(
        SET_COOKIE,
        HeaderValue::from_str(&format!(
            "{CSRF_COOKIE}={csrf}; Path=/auth; HttpOnly; SameSite=Strict; Max-Age=1800"
        ))
        .expect("valid CSRF cookie"),
    );
    response
}

fn verify_csrf(headers: &HeaderMap, submitted: &str) -> AppResult<()> {
    let cookie = cookie_value(headers, CSRF_COOKIE).ok_or_else(|| {
        AppError::bad_request(
            "csrf_failed",
            "The form expired. Reload the page and try again.",
        )
    })?;
    if !constant_time_eq(&cookie, submitted) {
        return Err(AppError::bad_request(
            "csrf_failed",
            "The form could not be verified. Reload and try again.",
        ));
    }
    Ok(())
}

fn safe_return_to(value: Option<&str>) -> Option<&str> {
    value.filter(|path| {
        path.starts_with('/') && !path.starts_with("//") && !path.contains(['\r', '\n'])
    })
}

fn auth_page(
    state: &AppState,
    mode: &str,
    value: Option<&str>,
    email: Option<&str>,
    error: Option<&str>,
) -> String {
    let (eyebrow, title, subtitle, action, button) = match mode {
        "sign-up" => (
            "CREATE ACCOUNT",
            "Start with Aegis".into(),
            "One identity, visible from end to end.",
            "/auth/sign-up",
            "Create account",
        ),
        "forgot" => (
            "ACCOUNT RECOVERY",
            "Reset your password".into(),
            "We’ll send a one-time link to your inbox.",
            "/auth/forgot-password",
            "Send reset link",
        ),
        "reset" => (
            "ACCOUNT RECOVERY",
            "Choose a new password".into(),
            "Existing sessions will be revoked.",
            "/auth/reset-password",
            "Change password",
        ),
        _ => (
            "SECURE SIGN IN",
            format!("Continue to {}", state.config.project.name),
            "Use your verified email and password.",
            "/auth/sign-in",
            "Continue",
        ),
    };
    let error_html = error.map(|message| format!("<div class=\"notice error\"><strong>Couldn’t continue</strong><span>{}</span></div>", escape(message))).unwrap_or_default();
    let hidden = if mode == "reset" {
        format!(
            "<input type=\"hidden\" name=\"token\" value=\"{}\">",
            escape(value.unwrap_or_default())
        )
    } else {
        format!(
            "<input type=\"hidden\" name=\"return_to\" value=\"{}\">",
            escape(safe_return_to(value).unwrap_or(""))
        )
    };
    let fields = match mode {
        "sign-up" => format!("<label>Name<input name=\"display_name\" autocomplete=\"name\" required placeholder=\"Aymar\"></label><label>Email<input type=\"email\" name=\"email\" autocomplete=\"email\" value=\"{}\" required placeholder=\"you@example.com\"></label><label>Password<input type=\"password\" name=\"password\" autocomplete=\"new-password\" minlength=\"10\" required placeholder=\"At least 10 characters\"></label>", escape(email.unwrap_or_default())),
        "forgot" => "<label>Email<input type=\"email\" name=\"email\" autocomplete=\"email\" required placeholder=\"you@example.com\"></label>".into(),
        "reset" => "<label>New password<input type=\"password\" name=\"password\" autocomplete=\"new-password\" minlength=\"10\" required placeholder=\"At least 10 characters\"></label>".into(),
        _ => format!("<label>Email<input type=\"email\" name=\"email\" autocomplete=\"email\" value=\"{}\" required placeholder=\"you@example.com\"></label><label>Password<span><a href=\"/auth/forgot-password\">Forgot password?</a></span><input type=\"password\" name=\"password\" autocomplete=\"current-password\" required placeholder=\"Your password\"></label>", escape(email.unwrap_or_default())),
    };
    let footer = match mode {
        "sign-up" => "Already have an account? <a href=\"/auth/sign-in\">Sign in</a>",
        "sign-in" => "New here? <a href=\"/auth/sign-up\">Create an account</a>",
        _ => "Remembered it? <a href=\"/auth/sign-in\">Back to sign in</a>",
    };
    shell(
        state,
        &format!(
            r#"<main class="auth-wrap"><section class="auth-card"><div class="brand"><span class="brand-mark">A</span><span>AEGIS</span></div><div class="eyebrow">{eyebrow}</div><h1>{title}</h1><p class="subtitle">{subtitle}</p>{error_html}<form method="post" action="{action}"><input type="hidden" name="csrf" value="{{{{CSRF}}}}">{hidden}{fields}<button>{button}<span>→</span></button></form><p class="auth-footer">{footer}</p></section><aside class="auth-aside"><div><span class="pulse"></span> Identity server online</div><pre>Authorization Code + PKCE<br>RS256 · rotating refresh tokens<br>{}</pre></aside></main>"#,
            escape(&state.config.server.issuer)
        ),
    )
}

fn message_page(state: &AppState, title: &str, message: &str, href: &str, label: &str) -> String {
    shell(
        state,
        &format!(
            "<main class=\"auth-wrap\"><section class=\"auth-card message\"><div class=\"brand\"><span class=\"brand-mark\">A</span><span>AEGIS</span></div><div class=\"success-mark\">✓</div><h1>{}</h1><p class=\"subtitle\">{}</p><a class=\"primary-link\" href=\"{}\">{} <span>→</span></a></section></main>",
            escape(title),
            escape(message),
            escape(href),
            escape(label)
        ),
    )
}

fn shell(state: &AppState, body: &str) -> String {
    format!(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="dark"><title>{} · Aegis</title><style>
    *{{box-sizing:border-box}}:root{{--bg:#090b0d;--panel:#111418;--line:#282d32;--text:#f5f7f8;--muted:#89939d;--accent:#6df0b1}}body{{margin:0;background:var(--bg);color:var(--text);font-family:Inter,ui-sans-serif,system-ui,sans-serif;min-height:100vh}}body:before{{content:"";position:fixed;inset:0;background-image:linear-gradient(#ffffff05 1px,transparent 1px),linear-gradient(90deg,#ffffff05 1px,transparent 1px);background-size:42px 42px;mask-image:linear-gradient(to bottom,black,transparent 80%);pointer-events:none}}a{{color:var(--text)}}.auth-wrap{{min-height:100vh;display:grid;grid-template-columns:minmax(420px,560px) minmax(260px,420px);place-content:center;gap:1px;padding:32px;position:relative}}.auth-card,.auth-aside{{background:var(--panel);border:1px solid var(--line)}}.auth-card{{padding:52px 56px}}.auth-aside{{padding:28px;display:flex;flex-direction:column;justify-content:flex-end;color:var(--muted);font:12px ui-monospace,monospace}}.auth-aside div{{border-bottom:1px solid var(--line);padding-bottom:18px;margin-bottom:18px}}.auth-aside pre{{line-height:2;color:#c4cbd1;white-space:pre-wrap}}.pulse{{display:inline-block;width:7px;height:7px;border-radius:50%;background:var(--accent);box-shadow:0 0 12px var(--accent);margin-right:8px}}.brand{{display:flex;align-items:center;gap:10px;font:bold 12px ui-monospace,monospace;letter-spacing:.18em;margin-bottom:58px}}.brand-mark{{display:grid;place-items:center;width:28px;height:28px;border:1px solid var(--accent);color:var(--accent);border-radius:7px}}.eyebrow{{font:11px ui-monospace,monospace;letter-spacing:.18em;color:var(--accent);margin-bottom:15px}}h1{{font-size:36px;letter-spacing:-.04em;margin:0 0 12px}}.subtitle{{color:var(--muted);line-height:1.6;margin:0 0 34px}}form{{display:grid;gap:20px}}label{{display:grid;grid-template-columns:1fr auto;gap:8px;color:#c4cbd1;font-size:13px}}label span a{{color:var(--muted);font-size:12px}}input{{grid-column:1/-1;width:100%;border:1px solid var(--line);background:#0b0d10;color:var(--text);padding:14px 15px;border-radius:7px;outline:none;font:inherit}}input:focus{{border-color:#73808a;box-shadow:0 0 0 3px #ffffff08}}button,.primary-link{{margin-top:5px;border:0;background:var(--text);color:#090b0d;padding:14px 16px;border-radius:7px;font-weight:700;display:flex;justify-content:space-between;text-decoration:none;cursor:pointer}}.auth-footer{{font-size:13px;color:var(--muted);margin:28px 0 0}}.notice{{padding:13px 14px;border:1px solid #723b3b;background:#2a1717;border-radius:7px;display:grid;gap:4px;font-size:13px;margin:-12px 0 24px}}.notice span{{color:#eaa}}.message{{min-height:500px;display:flex;flex-direction:column;justify-content:center}}.success-mark{{width:54px;height:54px;border:1px solid var(--accent);color:var(--accent);display:grid;place-items:center;border-radius:50%;font-size:24px;margin-bottom:28px}}@media(max-width:760px){{.auth-wrap{{display:block;padding:16px}}.auth-card{{padding:38px 28px;min-height:calc(100vh - 32px)}}.auth-aside{{display:none}}.brand{{margin-bottom:48px}}}}
    </style></head><body>{body}</body></html>"#,
        escape(&state.config.project.name)
    )
}

fn escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}
