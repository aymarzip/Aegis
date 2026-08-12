use axum::{
    Json,
    extract::State,
    http::{HeaderMap, HeaderValue, StatusCode, header::SET_COOKIE},
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::{
    error::{AppError, AppResult},
    ids,
    security::{cookie_value, hash_token, password_hash, password_verify, random_token},
    state::{AppState, now},
};

// Pre-computed Argon2id hash used for constant-time comparison on unknown accounts.
// Prevents timing side-channels that would reveal whether an email is registered.
const DUMMY_HASH: &str = "$argon2id$v=19$m=19456,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$vICEbFtOQMFy8wMEhmY3BYjhJjKhRi51vMYD8mLCplo";

pub const SESSION_COOKIE: &str = "aegis_session";

#[derive(Debug, Deserialize)]
pub struct RegisterInput {
    pub email: String,
    pub password: String,
    pub display_name: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct LoginInput {
    pub email: String,
    pub password: String,
}

#[derive(Debug, Deserialize)]
pub struct EmailInput {
    pub email: String,
}

#[derive(Debug, Deserialize)]
pub struct ResetInput {
    pub token: String,
    pub password: String,
}

#[derive(Debug, Deserialize)]
pub struct ChangePasswordInput {
    pub current_password: String,
    pub new_password: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct CurrentUser {
    pub id: String,
    pub email: String,
    pub display_name: String,
    pub email_verified: bool,
    pub session_id: String,
    pub auth_time: i64,
}

pub struct NewSession {
    pub id: String,
    pub token: String,
    pub expires_at: i64,
}

pub async fn register(
    State(state): State<AppState>,
    Json(input): Json<RegisterInput>,
) -> AppResult<impl IntoResponse> {
    let request_id = ids::new("req");
    let user_id = register_user(&state, input, &request_id).await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "id": user_id,
            "message": "Account created. Open the development mailbox to verify your email.",
            "request_id": request_id,
        })),
    ))
}

pub async fn login(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<LoginInput>,
) -> AppResult<Response> {
    let request_id = ids::new("req");
    let user_agent = headers
        .get("user-agent")
        .and_then(|value| value.to_str().ok());
    let (user, session) = login_user(
        &state,
        &input.email,
        &input.password,
        user_agent,
        &request_id,
    )
    .await?;
    let mut response = (
        StatusCode::OK,
        Json(json!({
            "user": user,
            "session": { "id": session.id, "expires_at": session.expires_at },
            "request_id": request_id,
        })),
    )
        .into_response();
    response.headers_mut().insert(
        SET_COOKIE,
        HeaderValue::from_str(&session_cookie(&state, &session.token, session.expires_at))
            .map_err(|_| {
                AppError::bad_request("invalid_cookie", "Session cookie could not be created.")
            })?,
    );
    Ok(response)
}

pub async fn forgot(
    State(state): State<AppState>,
    Json(input): Json<EmailInput>,
) -> AppResult<impl IntoResponse> {
    request_password_reset(&state, &input.email, &ids::new("req")).await?;
    Ok((
        StatusCode::ACCEPTED,
        Json(json!({ "message": "If the account exists, a reset email has been sent." })),
    ))
}

pub async fn reset(
    State(state): State<AppState>,
    Json(input): Json<ResetInput>,
) -> AppResult<impl IntoResponse> {
    reset_password(&state, &input.token, &input.password, &ids::new("req")).await?;
    Ok(Json(
        json!({ "message": "Password changed. Sign in again on all devices." }),
    ))
}

pub async fn logout(State(state): State<AppState>, headers: HeaderMap) -> AppResult<Response> {
    if let Some(token) = cookie_value(&headers, SESSION_COOKIE) {
        sqlx::query(
            "UPDATE sessions SET revoked_at = ? WHERE token_hash = ? AND revoked_at IS NULL",
        )
        .bind(now())
        .bind(hash_token(&token))
        .execute(&state.db)
        .await?;
    }
    let mut response = Json(json!({ "message": "Signed out" })).into_response();
    response.headers_mut().insert(
        SET_COOKIE,
        HeaderValue::from_static("aegis_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0"),
    );
    Ok(response)
}

pub async fn logout_all(State(state): State<AppState>, headers: HeaderMap) -> AppResult<Response> {
    let user = current_user(&state, &headers)
        .await?
        .ok_or_else(|| AppError::unauthorized("Sign in is required."))?;
    let timestamp = now();
    let mut tx = state.db.begin().await?;
    sqlx::query("UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL")
        .bind(timestamp)
        .bind(&user.id)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "UPDATE refresh_tokens SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL",
    )
    .bind(timestamp)
    .bind(&user.id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    state
        .audit(
            Some(&user.id),
            "session.revoked_all",
            true,
            &ids::new("req"),
            json!({}),
        )
        .await;
    let mut response = Json(json!({ "message": "Signed out on all devices" })).into_response();
    response.headers_mut().insert(
        SET_COOKIE,
        HeaderValue::from_static("aegis_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0"),
    );
    Ok(response)
}

pub async fn change_password(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<ChangePasswordInput>,
) -> AppResult<Response> {
    let user = current_user(&state, &headers)
        .await?
        .ok_or_else(|| AppError::unauthorized("Sign in is required."))?;
    validate_password(&input.new_password)?;
    let (encoded,): (String,) = sqlx::query_as("SELECT password_hash FROM users WHERE id = ?")
        .bind(&user.id)
        .fetch_one(&state.db)
        .await?;
    if !password_verify(&input.current_password, &encoded) {
        return Err(AppError::unauthorized("Current password is incorrect."));
    }
    let replacement = password_hash(&input.new_password).map_err(AppError::from)?;
    let timestamp = now();
    let mut tx = state.db.begin().await?;
    sqlx::query("UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?")
        .bind(replacement)
        .bind(timestamp)
        .bind(&user.id)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND id != ? AND revoked_at IS NULL",
    )
    .bind(timestamp)
    .bind(&user.id)
    .bind(&user.session_id)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "UPDATE refresh_tokens SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL",
    )
    .bind(timestamp)
    .bind(&user.id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    state
        .audit(
            Some(&user.id),
            "password.changed",
            true,
            &ids::new("req"),
            json!({ "other_sessions_revoked": true }),
        )
        .await;
    Ok(
        Json(json!({ "message": "Password changed. Other sessions were revoked." }))
            .into_response(),
    )
}

pub async fn me(State(state): State<AppState>, headers: HeaderMap) -> AppResult<Json<CurrentUser>> {
    current_user(&state, &headers)
        .await?
        .map(Json)
        .ok_or_else(|| AppError::unauthorized("Sign in is required."))
}

pub async fn register_user(
    state: &AppState,
    input: RegisterInput,
    request_id: &str,
) -> AppResult<String> {
    if !state.config.authentication.email_password.enabled {
        return Err(AppError::bad_request(
            "password_auth_disabled",
            "Email/password registration is disabled.",
        ));
    }
    let email = normalize_email(&input.email)?;
    validate_password(&input.password)?;
    let display_name = input
        .display_name
        .unwrap_or_else(|| email.split('@').next().unwrap_or("User").to_owned());
    if display_name.trim().is_empty() || display_name.len() > 100 {
        return Err(AppError::bad_request(
            "invalid_display_name",
            "Display name must be between 1 and 100 characters.",
        ));
    }
    let existing: Option<(String,)> = sqlx::query_as("SELECT id FROM users WHERE email = ?")
        .bind(&email)
        .fetch_optional(&state.db)
        .await?;
    if existing.is_some() {
        return Err(AppError::conflict(
            "account_exists",
            "An account with this email already exists.",
        ));
    }
    let user_id = ids::new("usr");
    let password = password_hash(&input.password).map_err(AppError::from)?;
    let timestamp = now();
    sqlx::query("INSERT INTO users (id, email, display_name, password_hash, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)")
        .bind(&user_id).bind(&email).bind(display_name.trim()).bind(password).bind(timestamp).bind(timestamp)
        .execute(&state.db).await?;
    send_email_token(state, &user_id, &email, "verify_email").await?;
    state
        .audit(
            Some(&user_id),
            "user.created",
            true,
            request_id,
            json!({ "email": email }),
        )
        .await;
    Ok(user_id)
}

pub async fn verify_email(state: &AppState, raw_token: &str, request_id: &str) -> AppResult<()> {
    let token_hash = hash_token(raw_token);
    let row: Option<(String, i64, Option<i64>)> = sqlx::query_as(
        "SELECT user_id, expires_at, used_at FROM email_tokens WHERE token_hash = ? AND kind = 'verify_email'"
    ).bind(&token_hash).fetch_optional(&state.db).await?;
    let (user_id, expires_at, used_at) = row.ok_or_else(|| {
        AppError::bad_request(
            "invalid_verification_token",
            "This verification link is invalid.",
        )
    })?;
    if used_at.is_some() {
        return Ok(());
    }
    if expires_at < now() {
        return Err(AppError::bad_request(
            "expired_verification_token",
            "This verification link has expired.",
        ));
    }
    let mut tx = state.db.begin().await?;
    let changed =
        sqlx::query("UPDATE email_tokens SET used_at = ? WHERE token_hash = ? AND used_at IS NULL")
            .bind(now())
            .bind(&token_hash)
            .execute(&mut *tx)
            .await?
            .rows_affected();
    if changed == 1 {
        sqlx::query("UPDATE users SET email_verified = 1, updated_at = ? WHERE id = ?")
            .bind(now())
            .bind(&user_id)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    state
        .audit(
            Some(&user_id),
            "user.email_verified",
            true,
            request_id,
            json!({}),
        )
        .await;
    Ok(())
}

pub async fn login_user(
    state: &AppState,
    email: &str,
    password: &str,
    user_agent: Option<&str>,
    request_id: &str,
) -> AppResult<(CurrentUser, NewSession)> {
    let email = normalize_email(email)?;
    if !state.check_login_rate_limit(&email).await {
        state
            .metrics
            .login_failures
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        state
            .audit(
                None,
                "login.failed",
                false,
                request_id,
                json!({ "reason": "rate_limited" }),
            )
            .await;
        return Err(AppError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "login_rate_limited",
            "Too many sign-in attempts. Try again in a minute.",
        ));
    }
    let row: Option<(String, String, String, String, i64)> = sqlx::query_as(
        "SELECT id, email, display_name, password_hash, email_verified FROM users WHERE email = ?",
    )
    .bind(&email)
    .fetch_optional(&state.db)
    .await?;
    let verified = match &row {
        Some((_, _, _, encoded, _)) => password_verify(password, encoded),
        None => {
            let _ = password_verify(password, DUMMY_HASH);
            false
        }
    };
    if !verified {
        state
            .metrics
            .login_failures
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        state
            .audit(
                row.as_ref().map(|item| item.0.as_str()),
                "login.failed",
                false,
                request_id,
                json!({ "reason": "invalid_credentials" }),
            )
            .await;
        return Err(AppError::unauthorized("Email or password is incorrect."));
    }
    let (user_id, email, display_name, _, email_verified) = row.expect("verified account exists");
    if email_verified == 0
        && state
            .config
            .authentication
            .email_password
            .email_verification
            == "required"
    {
        return Err(AppError::new(
            StatusCode::FORBIDDEN,
            "email_not_verified",
            "Verify your email before signing in. Open the development mailbox.",
        ));
    }
    let session = create_session(state, &user_id, None, user_agent).await?;
    state
        .metrics
        .logins
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    state
        .audit(
            Some(&user_id),
            "login.succeeded",
            true,
            request_id,
            json!({ "session_id": session.id }),
        )
        .await;
    Ok((
        CurrentUser {
            id: user_id,
            email,
            display_name,
            email_verified: email_verified != 0,
            session_id: session.id.clone(),
            auth_time: now(),
        },
        session,
    ))
}

pub async fn create_session(
    state: &AppState,
    user_id: &str,
    application_id: Option<&str>,
    user_agent: Option<&str>,
) -> AppResult<NewSession> {
    let id = ids::new("ses");
    let token = random_token(32);
    let timestamp = now();
    let expires_at = timestamp + state.config.session_ttl();
    sqlx::query("INSERT INTO sessions (id, user_id, token_hash, application_id, user_agent, created_at, last_active, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)")
        .bind(&id).bind(user_id).bind(hash_token(&token)).bind(application_id).bind(user_agent)
        .bind(timestamp).bind(timestamp).bind(expires_at).execute(&state.db).await?;
    Ok(NewSession {
        id,
        token,
        expires_at,
    })
}

pub async fn current_user(state: &AppState, headers: &HeaderMap) -> AppResult<Option<CurrentUser>> {
    let Some(token) = cookie_value(headers, SESSION_COOKIE) else {
        return Ok(None);
    };
    let timestamp = now();
    let row: Option<(String, String, String, String, i64, i64)> = sqlx::query_as(
        "SELECT u.id, u.email, u.display_name, s.id, u.email_verified, s.created_at FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ? AND s.revoked_at IS NULL AND s.expires_at > ?"
    ).bind(hash_token(&token)).bind(timestamp).fetch_optional(&state.db).await?;
    if let Some((id, email, display_name, session_id, verified, auth_time)) = row {
        sqlx::query("UPDATE sessions SET last_active = ? WHERE id = ?")
            .bind(timestamp)
            .bind(&session_id)
            .execute(&state.db)
            .await?;
        Ok(Some(CurrentUser {
            id,
            email,
            display_name,
            email_verified: verified != 0,
            session_id,
            auth_time,
        }))
    } else {
        Ok(None)
    }
}

pub async fn request_password_reset(
    state: &AppState,
    email: &str,
    request_id: &str,
) -> AppResult<()> {
    let email = normalize_email(email)?;
    let user: Option<(String,)> = sqlx::query_as("SELECT id FROM users WHERE email = ?")
        .bind(&email)
        .fetch_optional(&state.db)
        .await?;
    if let Some((user_id,)) = user {
        send_email_token(state, &user_id, &email, "reset_password").await?;
        state
            .audit(
                Some(&user_id),
                "password.reset_requested",
                true,
                request_id,
                json!({}),
            )
            .await;
    }
    Ok(())
}

pub async fn reset_password(
    state: &AppState,
    raw_token: &str,
    password: &str,
    request_id: &str,
) -> AppResult<()> {
    validate_password(password)?;
    let token_hash = hash_token(raw_token);
    let row: Option<(String, i64, Option<i64>)> = sqlx::query_as(
        "SELECT user_id, expires_at, used_at FROM email_tokens WHERE token_hash = ? AND kind = 'reset_password'"
    ).bind(&token_hash).fetch_optional(&state.db).await?;
    let (user_id, expires_at, used_at) = row.ok_or_else(|| {
        AppError::bad_request(
            "invalid_reset_token",
            "This password reset link is invalid.",
        )
    })?;
    if used_at.is_some() || expires_at < now() {
        return Err(AppError::bad_request(
            "expired_reset_token",
            "This password reset link has expired or was already used.",
        ));
    }
    let encoded = password_hash(password).map_err(AppError::from)?;
    let timestamp = now();
    let mut tx = state.db.begin().await?;
    let changed =
        sqlx::query("UPDATE email_tokens SET used_at = ? WHERE token_hash = ? AND used_at IS NULL")
            .bind(timestamp)
            .bind(&token_hash)
            .execute(&mut *tx)
            .await?
            .rows_affected();
    if changed != 1 {
        return Err(AppError::bad_request(
            "reset_token_used",
            "This reset link was already used.",
        ));
    }
    sqlx::query("UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?")
        .bind(encoded)
        .bind(timestamp)
        .bind(&user_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL")
        .bind(timestamp)
        .bind(&user_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "UPDATE refresh_tokens SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL",
    )
    .bind(timestamp)
    .bind(&user_id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    state
        .audit(
            Some(&user_id),
            "password.reset",
            true,
            request_id,
            json!({ "sessions_revoked": true }),
        )
        .await;
    Ok(())
}

async fn send_email_token(
    state: &AppState,
    user_id: &str,
    email: &str,
    kind: &str,
) -> AppResult<()> {
    let token = random_token(32);
    let timestamp = now();
    let (subject, path, intro) = if kind == "verify_email" {
        (
            format!("Verify your {} account", state.config.project.name),
            "verify",
            "Verify your email address",
        )
    } else {
        (
            format!("Reset your {} password", state.config.project.name),
            "reset-password",
            "Reset your password",
        )
    };
    let link = format!(
        "{}/auth/{}?token={}",
        state.config.server.issuer, path, token
    );
    sqlx::query("INSERT INTO email_tokens (id, user_id, kind, token_hash, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?)")
        .bind(ids::new("emt")).bind(user_id).bind(kind).bind(hash_token(&token)).bind(timestamp + 3_600).bind(timestamp)
        .execute(&state.db).await?;
    sqlx::query("INSERT INTO mailbox (id, to_address, subject, text_body, html_body, created_at) VALUES (?, ?, ?, ?, ?, ?)")
        .bind(ids::new("mail")).bind(email).bind(&subject)
        .bind(format!("{intro}: {link}\n\nThis link expires in one hour."))
        .bind(format!(concat!(
            "<!doctype html><html><body style=\"margin:0;background:#f4f6f5;color:#111;font-family:Arial,sans-serif;padding:40px\">",
            "<main style=\"max-width:520px;margin:auto;background:#fff;border:1px solid #dfe4e1;padding:42px\">",
            "<div style=\"font:700 12px monospace;letter-spacing:3px;color:#16794b;margin-bottom:48px\">AEGIS</div>",
            "<h1 style=\"font-size:28px;letter-spacing:-1px;margin:0 0 14px\">{intro}</h1>",
            "<p style=\"color:#5d6661;line-height:1.6;margin:0 0 28px\">Continue to secure your account. This one-time link expires in one hour.</p>",
            "<a href=\"{link}\" target=\"_top\" style=\"display:inline-block;background:#111;color:#fff;text-decoration:none;padding:13px 20px;border-radius:5px;font-weight:700\">Continue →</a>",
            "</main></body></html>"
        ), intro = intro, link = link))
        .bind(timestamp).execute(&state.db).await?;
    Ok(())
}

pub fn session_cookie(state: &AppState, token: &str, expires_at: i64) -> String {
    let secure = if state.config.server.issuer.starts_with("https://") {
        "; Secure"
    } else {
        ""
    };
    format!(
        "{SESSION_COOKIE}={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={}{}",
        (expires_at - now()).max(0),
        secure
    )
}

fn normalize_email(email: &str) -> AppResult<String> {
    let email = email.trim().to_lowercase();
    let valid = email.len() <= 254
        && email.split_once('@').is_some_and(|(local, domain)| {
            !local.is_empty() && domain.contains('.') && !domain.starts_with('.')
        });
    if !valid {
        return Err(AppError::bad_request(
            "invalid_email",
            "Enter a valid email address.",
        ));
    }
    Ok(email)
}

fn validate_password(password: &str) -> AppResult<()> {
    if password.len() < 10 || password.len() > 256 {
        return Err(AppError::bad_request(
            "weak_password",
            "Use a password between 10 and 256 characters.",
        ));
    }
    Ok(())
}
