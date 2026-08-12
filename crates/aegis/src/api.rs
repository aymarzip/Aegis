use axum::{
    Json,
    extract::{Path, Query, State},
    http::StatusCode,
};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{
    error::{AppError, AppResult},
    ids,
    state::{AppState, now},
};

type SessionRow = (
    String,
    String,
    String,
    Option<String>,
    Option<String>,
    i64,
    i64,
    i64,
    Option<i64>,
);
type AuditRow = (String, Option<String>, String, i64, String, String, i64);

#[derive(Debug, Deserialize)]
pub struct ListQuery {
    pub q: Option<String>,
    pub event: Option<String>,
    pub request_id: Option<String>,
    pub limit: Option<i64>,
}

#[derive(Debug, Deserialize)]
pub struct CreateApplication {
    pub name: String,
    #[serde(default = "default_app_type")]
    pub application_type: String,
    pub redirect_uris: Vec<String>,
}

pub async fn dashboard(State(state): State<AppState>) -> AppResult<Json<Value>> {
    ensure_console(&state)?;
    let users: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM users")
        .fetch_one(&state.db)
        .await?;
    let sessions: (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM sessions WHERE revoked_at IS NULL AND expires_at > ?")
            .bind(now())
            .fetch_one(&state.db)
            .await?;
    let logins: (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM audit_log WHERE event = 'login.succeeded' AND created_at > ?",
    )
    .bind(now() - 86_400)
    .fetch_one(&state.db)
    .await?;
    let failures: (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM audit_log WHERE event = 'login.failed' AND created_at > ?",
    )
    .bind(now() - 86_400)
    .fetch_one(&state.db)
    .await?;
    let events: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM audit_log WHERE (event LIKE 'security.%' OR event LIKE '%reuse%') AND created_at > ?").bind(now() - 86_400).fetch_one(&state.db).await?;
    Ok(Json(json!({
        "project": state.config.project.name,
        "environment": if state.development { "Development" } else { "Production" },
        "users": users.0,
        "active_sessions": sessions.0,
        "logins_24h": logins.0,
        "failed_logins_24h": failures.0,
        "security_events_24h": events.0,
        "issuer": state.config.server.issuer,
    })))
}

pub async fn users(
    State(state): State<AppState>,
    Query(query): Query<ListQuery>,
) -> AppResult<Json<Value>> {
    ensure_console(&state)?;
    let limit = query.limit.unwrap_or(100).clamp(1, 250);
    let search = format!("%{}%", query.q.unwrap_or_default());
    let rows: Vec<(String, String, String, i64, i64, Option<i64>)> = sqlx::query_as(
        "SELECT u.id, u.email, u.display_name, u.email_verified, u.created_at, MAX(s.last_active) FROM users u LEFT JOIN sessions s ON s.user_id = u.id WHERE u.email LIKE ? OR u.display_name LIKE ? GROUP BY u.id ORDER BY u.created_at DESC LIMIT ?"
    ).bind(&search).bind(&search).bind(limit).fetch_all(&state.db).await?;
    Ok(Json(Value::Array(rows.into_iter().map(|row| json!({
        "id": row.0, "email": row.1, "display_name": row.2, "email_verified": row.3 != 0,
        "created_at": row.4, "last_active": row.5,
    })).collect())))
}

pub async fn sessions(State(state): State<AppState>) -> AppResult<Json<Value>> {
    ensure_console(&state)?;
    let rows: Vec<SessionRow> = sqlx::query_as(
        "SELECT s.id, u.email, u.display_name, a.name, s.user_agent, s.created_at, s.last_active, s.expires_at, s.revoked_at FROM sessions s JOIN users u ON u.id = s.user_id LEFT JOIN applications a ON a.id = s.application_id ORDER BY s.last_active DESC LIMIT 250"
    ).fetch_all(&state.db).await?;
    Ok(Json(Value::Array(rows.into_iter().map(|row| json!({
        "id": row.0, "email": row.1, "display_name": row.2, "application": row.3,
        "user_agent": row.4, "created_at": row.5, "last_active": row.6, "expires_at": row.7,
        "revoked": row.8.is_some(),
    })).collect())))
}

pub async fn revoke_session(
    State(state): State<AppState>,
    Path(session_id): Path<String>,
) -> AppResult<StatusCode> {
    ensure_console(&state)?;
    let changed =
        sqlx::query("UPDATE sessions SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL")
            .bind(now())
            .bind(&session_id)
            .execute(&state.db)
            .await?
            .rows_affected();
    if changed == 0 {
        return Err(AppError::not_found(
            "Session was not found or is already revoked.",
        ));
    }
    sqlx::query(
        "UPDATE refresh_tokens SET revoked_at = ? WHERE session_id = ? AND revoked_at IS NULL",
    )
    .bind(now())
    .bind(&session_id)
    .execute(&state.db)
    .await?;
    state
        .audit(
            None,
            "session.revoked",
            true,
            &ids::new("req"),
            json!({ "session_id": session_id }),
        )
        .await;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn applications(State(state): State<AppState>) -> AppResult<Json<Value>> {
    ensure_console(&state)?;
    let rows: Vec<(String, String, String, String, String, String, i64)> = sqlx::query_as(
        "SELECT id, name, client_id, application_type, redirect_uris, allowed_origins, created_at FROM applications ORDER BY created_at"
    ).fetch_all(&state.db).await?;
    Ok(Json(Value::Array(rows.into_iter().map(|row| json!({
        "id": row.0, "name": row.1, "client_id": row.2, "application_type": row.3,
        "redirect_uris": serde_json::from_str::<Value>(&row.4).unwrap_or(json!([])),
        "allowed_origins": serde_json::from_str::<Value>(&row.5).unwrap_or(json!([])), "created_at": row.6,
    })).collect())))
}

pub async fn create_application(
    State(state): State<AppState>,
    Json(input): Json<CreateApplication>,
) -> AppResult<(StatusCode, Json<Value>)> {
    ensure_console(&state)?;
    if input.name.trim().is_empty() || input.name.len() > 100 {
        return Err(AppError::bad_request(
            "invalid_name",
            "Application name is required.",
        ));
    }
    if !["web", "spa", "mobile", "machine"].contains(&input.application_type.as_str()) {
        return Err(AppError::bad_request(
            "invalid_application_type",
            "Type must be web, spa, mobile, or machine.",
        ));
    }
    if input.redirect_uris.is_empty() && input.application_type != "machine" {
        return Err(AppError::bad_request(
            "redirect_uri_required",
            "At least one redirect URI is required.",
        ));
    }
    for redirect in &input.redirect_uris {
        validate_redirect(redirect)?;
    }
    let id = ids::new("app");
    let client_id = ids::new("app");
    sqlx::query("INSERT INTO applications (id, name, client_id, application_type, redirect_uris, created_at) VALUES (?, ?, ?, ?, ?, ?)")
        .bind(&id).bind(input.name.trim()).bind(&client_id).bind(&input.application_type)
        .bind(json!(input.redirect_uris).to_string()).bind(now()).execute(&state.db).await?;
    state
        .audit(
            None,
            "application.created",
            true,
            &ids::new("req"),
            json!({ "application_id": id }),
        )
        .await;
    Ok((
        StatusCode::CREATED,
        Json(json!({ "id": id, "client_id": client_id })),
    ))
}

pub async fn mailbox(State(state): State<AppState>) -> AppResult<Json<Value>> {
    ensure_development(&state)?;
    let rows: Vec<(String, String, String, String, String, i64)> = sqlx::query_as(
        "SELECT id, to_address, subject, text_body, html_body, created_at FROM mailbox ORDER BY created_at DESC LIMIT 250"
    ).fetch_all(&state.db).await?;
    Ok(Json(Value::Array(rows.into_iter().map(|row| json!({
        "id": row.0, "to": row.1, "subject": row.2, "text": row.3, "html": row.4, "created_at": row.5,
    })).collect())))
}

pub async fn audit(
    State(state): State<AppState>,
    Query(query): Query<ListQuery>,
) -> AppResult<Json<Value>> {
    ensure_console(&state)?;
    let limit = query.limit.unwrap_or(200).clamp(1, 500);
    let event = format!("%{}%", query.event.unwrap_or_default());
    let rows: Vec<AuditRow> = sqlx::query_as(
        "SELECT id, user_id, event, success, request_id, metadata, created_at FROM audit_log WHERE event LIKE ? ORDER BY created_at DESC LIMIT ?"
    ).bind(event).bind(limit).fetch_all(&state.db).await?;
    Ok(Json(Value::Array(rows.into_iter().map(|row| json!({
        "id": row.0, "user_id": row.1, "event": row.2, "success": row.3 != 0,
        "request_id": row.4, "metadata": serde_json::from_str::<Value>(&row.5).unwrap_or(json!({})), "created_at": row.6,
    })).collect())))
}

pub async fn traces(
    State(state): State<AppState>,
    Query(query): Query<ListQuery>,
) -> AppResult<Json<Value>> {
    ensure_development(&state)?;
    let limit = query.limit.unwrap_or(250).clamp(1, 500);
    let request = format!("%{}%", query.request_id.unwrap_or_default());
    let rows: Vec<(String, String, String, String, i64, i64)> = sqlx::query_as(
        "SELECT id, request_id, event, detail, duration_ms, created_at FROM auth_traces WHERE request_id LIKE ? ORDER BY created_at DESC LIMIT ?"
    ).bind(request).bind(limit).fetch_all(&state.db).await?;
    Ok(Json(Value::Array(rows.into_iter().map(|row| json!({
        "id": row.0, "request_id": row.1, "event": row.2,
        "detail": serde_json::from_str::<Value>(&row.3).unwrap_or(json!({})), "duration_ms": row.4, "created_at": row.5,
    })).collect())))
}

fn ensure_console(state: &AppState) -> AppResult<()> {
    if state.development {
        Ok(())
    } else {
        Err(AppError::unauthorized(
            "The management API requires administrator authentication in production.",
        ))
    }
}

fn ensure_development(state: &AppState) -> AppResult<()> {
    if state.development {
        Ok(())
    } else {
        Err(AppError::not_found(
            "This development tool is disabled in production.",
        ))
    }
}

fn validate_redirect(value: &str) -> AppResult<()> {
    let parsed = url::Url::parse(value).map_err(|_| {
        AppError::bad_request(
            "invalid_redirect_uri",
            "Redirect URI must be an absolute URL.",
        )
    })?;
    if parsed.fragment().is_some() || !matches!(parsed.scheme(), "http" | "https") {
        return Err(AppError::bad_request(
            "invalid_redirect_uri",
            "Redirect URI must use HTTP(S) and cannot contain a fragment.",
        ));
    }
    if parsed.scheme() == "http" && !matches!(parsed.host_str(), Some("localhost" | "127.0.0.1")) {
        return Err(AppError::bad_request(
            "invalid_redirect_uri",
            "Non-local redirect URIs must use HTTPS.",
        ));
    }
    Ok(())
}

fn default_app_type() -> String {
    "web".into()
}
