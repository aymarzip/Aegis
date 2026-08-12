use std::sync::atomic::Ordering;

use axum::{
    Form, Json,
    extract::{Query, RawQuery, State},
    http::HeaderMap,
    response::{IntoResponse, Redirect, Response},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::Deserialize;
use serde_json::{Value, json};
use url::Url;

use crate::{
    auth,
    error::{AppError, AppResult},
    ids,
    security::{AccessClaims, IdClaims, hash_token, random_token, validate_pkce},
    state::{AppState, now},
};

type AuthorizationCodeRow = (
    String,
    String,
    String,
    String,
    String,
    Option<String>,
    i64,
    Option<i64>,
    String,
);
type RefreshTokenRow = (
    String,
    String,
    String,
    String,
    String,
    String,
    i64,
    Option<i64>,
    Option<i64>,
    Option<i64>,
);

#[derive(Debug, Deserialize)]
pub struct AuthorizeQuery {
    response_type: String,
    client_id: String,
    redirect_uri: String,
    code_challenge: String,
    code_challenge_method: String,
    #[serde(default = "default_scope")]
    scope: String,
    state: Option<String>,
    nonce: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct TokenForm {
    grant_type: String,
    code: Option<String>,
    redirect_uri: Option<String>,
    client_id: String,
    code_verifier: Option<String>,
    refresh_token: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct RevokeForm {
    token: String,
    #[allow(dead_code)]
    client_id: Option<String>,
}

pub async fn discovery(State(state): State<AppState>) -> Json<Value> {
    let issuer = &state.config.server.issuer;
    Json(json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/oauth/authorize"),
        "token_endpoint": format!("{issuer}/oauth/token"),
        "userinfo_endpoint": format!("{issuer}/oauth/userinfo"),
        "revocation_endpoint": format!("{issuer}/oauth/revoke"),
        "jwks_uri": format!("{issuer}/.well-known/jwks.json"),
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
        "token_endpoint_auth_methods_supported": ["none"],
        "code_challenge_methods_supported": ["S256"],
        "scopes_supported": ["openid", "profile", "email", "offline_access"],
        "claims_supported": ["sub", "iss", "aud", "exp", "iat", "sid", "email", "email_verified", "name", "nonce"]
    }))
}

pub async fn jwks(State(state): State<AppState>) -> Json<Value> {
    Json(json!({ "keys": [{
        "kty": "RSA",
        "use": "sig",
        "alg": "RS256",
        "kid": state.keys.kid,
        "n": state.keys.modulus,
        "e": state.keys.exponent,
    }] }))
}

pub async fn authorize(
    State(state): State<AppState>,
    headers: HeaderMap,
    RawQuery(raw): RawQuery,
    Query(query): Query<AuthorizeQuery>,
) -> AppResult<Response> {
    let app: Option<(String, String, String)> =
        sqlx::query_as("SELECT id, name, redirect_uris FROM applications WHERE client_id = ?")
            .bind(&query.client_id)
            .fetch_optional(&state.db)
            .await?;
    let (_application_id, application_name, redirect_json) = app.ok_or_else(|| {
        AppError::bad_request("invalid_client", "The OAuth client_id is not registered.")
    })?;
    let redirects: Vec<String> = serde_json::from_str(&redirect_json).unwrap_or_default();
    if !redirects
        .iter()
        .any(|allowed| allowed == &query.redirect_uri)
    {
        return Err(AppError::bad_request(
            "invalid_redirect_uri",
            format!(
                "{} is not registered for application \"{}\". Registered: {}",
                query.redirect_uri,
                application_name,
                redirects.join(", ")
            ),
        ));
    }
    if query.response_type != "code" {
        return Err(AppError::bad_request(
            "unsupported_response_type",
            "Only Authorization Code flow is supported.",
        ));
    }
    if query.code_challenge_method != "S256" || query.code_challenge.len() < 43 {
        return Err(AppError::bad_request(
            "invalid_pkce",
            "PKCE with code_challenge_method=S256 is required.",
        ));
    }
    validate_scope(&query.scope)?;
    let Some(user) = auth::current_user(&state, &headers).await? else {
        let return_to = format!("/oauth/authorize?{}", raw.unwrap_or_default());
        let encoded = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("return_to", &return_to)
            .finish();
        return Ok(Redirect::to(&format!("/auth/sign-in?{encoded}")).into_response());
    };
    let request_id = ids::new("req");
    state.trace(&request_id, "authorization.request", json!({ "client_id": query.client_id, "redirect_uri": query.redirect_uri, "scope": query.scope }), 0).await;
    state
        .trace(
            &request_id,
            "client.validated",
            json!({ "application": application_name }),
            2,
        )
        .await;
    state
        .trace(
            &request_id,
            "redirect_uri.validated",
            json!({ "redirect_uri": query.redirect_uri }),
            3,
        )
        .await;
    state
        .trace(
            &request_id,
            "user.authenticated",
            json!({ "user_id": user.id }),
            8,
        )
        .await;
    let code = random_token(32);
    let timestamp = now();
    sqlx::query("INSERT INTO authorization_codes (id, code_hash, user_id, client_id, redirect_uri, code_challenge, scope, nonce, request_id, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
        .bind(ids::new("cod")).bind(hash_token(&code)).bind(&user.id).bind(&query.client_id).bind(&query.redirect_uri)
        .bind(&query.code_challenge).bind(&query.scope).bind(&query.nonce).bind(&request_id).bind(timestamp).bind(timestamp + 300)
        .execute(&state.db).await?;
    state
        .trace(
            &request_id,
            "authorization_code.issued",
            json!({ "code": "[REDACTED]", "expires_in": 300 }),
            10,
        )
        .await;
    state
        .audit(
            Some(&user.id),
            "oauth.authorization_code_issued",
            true,
            &request_id,
            json!({ "client_id": query.client_id }),
        )
        .await;
    let mut redirect = Url::parse(&query.redirect_uri).map_err(|_| {
        AppError::bad_request("invalid_redirect_uri", "Redirect URI is not a valid URL.")
    })?;
    redirect
        .query_pairs_mut()
        .append_pair("code", &code)
        .append_pair("aegis_request_id", &request_id);
    if let Some(state_value) = &query.state {
        redirect.query_pairs_mut().append_pair("state", state_value);
    }
    Ok(Redirect::to(redirect.as_str()).into_response())
}

pub async fn token(
    State(state): State<AppState>,
    Form(form): Form<TokenForm>,
) -> AppResult<Json<Value>> {
    match form.grant_type.as_str() {
        "authorization_code" => exchange_code(&state, form).await.map(Json),
        "refresh_token" => refresh(&state, form).await.map(Json),
        _ => Err(AppError::bad_request(
            "unsupported_grant_type",
            "Supported grants are authorization_code and refresh_token.",
        )),
    }
}

async fn exchange_code(state: &AppState, form: TokenForm) -> AppResult<Value> {
    let raw_code = form
        .code
        .as_deref()
        .ok_or_else(|| AppError::bad_request("invalid_request", "code is required"))?;
    let redirect_uri = form
        .redirect_uri
        .as_deref()
        .ok_or_else(|| AppError::bad_request("invalid_request", "redirect_uri is required"))?;
    let verifier = form
        .code_verifier
        .as_deref()
        .ok_or_else(|| AppError::bad_request("invalid_request", "code_verifier is required"))?;
    let code_hash = hash_token(raw_code);
    let row: Option<AuthorizationCodeRow> = sqlx::query_as(
        "SELECT user_id, client_id, redirect_uri, code_challenge, scope, nonce, expires_at, used_at, request_id FROM authorization_codes WHERE code_hash = ?"
    ).bind(&code_hash).fetch_optional(&state.db).await?;
    let (
        user_id,
        client_id,
        expected_redirect,
        challenge,
        scope,
        nonce,
        expires_at,
        used_at,
        request_id,
    ) = row
        .ok_or_else(|| AppError::bad_request("invalid_grant", "Authorization code is invalid."))?;
    if used_at.is_some() || expires_at < now() {
        return Err(AppError::bad_request(
            "invalid_grant",
            "Authorization code expired or was already used.",
        ));
    }
    if client_id != form.client_id
        || expected_redirect != redirect_uri
        || !validate_pkce(verifier, &challenge)
    {
        state
            .audit(
                Some(&user_id),
                "oauth.code_exchange_failed",
                false,
                &request_id,
                json!({ "reason": "binding_or_pkce_mismatch" }),
            )
            .await;
        return Err(AppError::bad_request(
            "invalid_grant",
            "Authorization code validation failed. Check client, redirect URI, and PKCE verifier.",
        ));
    }
    let changed = sqlx::query(
        "UPDATE authorization_codes SET used_at = ? WHERE code_hash = ? AND used_at IS NULL",
    )
    .bind(now())
    .bind(&code_hash)
    .execute(&state.db)
    .await?
    .rows_affected();
    if changed != 1 {
        return Err(AppError::bad_request(
            "invalid_grant",
            "Authorization code was already used.",
        ));
    }
    let application: (String,) = sqlx::query_as("SELECT id FROM applications WHERE client_id = ?")
        .bind(&client_id)
        .fetch_one(&state.db)
        .await?;
    let session =
        auth::create_session(state, &user_id, Some(&application.0), Some("OAuth client")).await?;
    let tokens = issue_tokens(
        state,
        &user_id,
        &client_id,
        &scope,
        nonce,
        &session.id,
        None,
    )
    .await?;
    state
        .trace(
            &request_id,
            "code.exchanged",
            json!({ "client_id": client_id }),
            14,
        )
        .await;
    state.trace(&request_id, "tokens.issued", json!({ "access_token": "[REDACTED]", "id_token": "[REDACTED]", "refresh_token": "[REDACTED]" }), 16).await;
    state
        .trace(
            &request_id,
            "session.created",
            json!({ "session_id": session.id }),
            17,
        )
        .await;
    state
        .audit(
            Some(&user_id),
            "session.created",
            true,
            &request_id,
            json!({ "client_id": client_id, "session_id": session.id }),
        )
        .await;
    Ok(tokens)
}

async fn refresh(state: &AppState, form: TokenForm) -> AppResult<Value> {
    let raw = form
        .refresh_token
        .as_deref()
        .ok_or_else(|| AppError::bad_request("invalid_request", "refresh_token is required"))?;
    let token_hash = hash_token(raw);
    let row: Option<RefreshTokenRow> = sqlx::query_as(
        "SELECT r.id, r.session_id, r.user_id, r.client_id, r.family_id, r.scope, r.expires_at, r.used_at, r.revoked_at, s.revoked_at FROM refresh_tokens r JOIN sessions s ON s.id = r.session_id WHERE r.token_hash = ?"
    ).bind(&token_hash).fetch_optional(&state.db).await?;
    let (
        token_id,
        session_id,
        user_id,
        client_id,
        family_id,
        scope,
        expires_at,
        used_at,
        revoked_at,
        session_revoked,
    ) = row.ok_or_else(|| AppError::bad_request("invalid_grant", "Refresh token is invalid."))?;
    if client_id != form.client_id {
        return Err(AppError::bad_request(
            "invalid_grant",
            "Refresh token belongs to a different client.",
        ));
    }
    if used_at.is_some() {
        revoke_family(state, &family_id, &user_id).await?;
        state.metrics.refresh_reuse.fetch_add(1, Ordering::Relaxed);
        state
            .audit(
                Some(&user_id),
                "token.refresh_reuse_detected",
                false,
                &ids::new("req"),
                json!({ "family_id": family_id, "sessions_revoked": true }),
            )
            .await;
        return Err(AppError::bad_request(
            "refresh_token_reuse_detected",
            "Refresh token reuse detected. The token family and session were revoked.",
        ));
    }
    if revoked_at.is_some() || session_revoked.is_some() || expires_at < now() {
        return Err(AppError::bad_request(
            "invalid_grant",
            "Refresh token expired or was revoked.",
        ));
    }
    let timestamp = now();
    let changed = sqlx::query("UPDATE refresh_tokens SET used_at = ? WHERE id = ? AND used_at IS NULL AND revoked_at IS NULL")
        .bind(timestamp).bind(&token_id).execute(&state.db).await?.rows_affected();
    if changed != 1 {
        revoke_family(state, &family_id, &user_id).await?;
        return Err(AppError::bad_request(
            "refresh_token_reuse_detected",
            "Concurrent refresh detected. The token family was revoked.",
        ));
    }
    issue_tokens(
        state,
        &user_id,
        &client_id,
        &scope,
        None,
        &session_id,
        Some((&family_id, &token_id)),
    )
    .await
}

async fn issue_tokens(
    state: &AppState,
    user_id: &str,
    client_id: &str,
    scope: &str,
    nonce: Option<String>,
    session_id: &str,
    rotation: Option<(&str, &str)>,
) -> AppResult<Value> {
    let user: (String, String, i64) =
        sqlx::query_as("SELECT email, display_name, email_verified FROM users WHERE id = ?")
            .bind(user_id)
            .fetch_one(&state.db)
            .await?;
    let timestamp = now();
    let access_exp = timestamp + state.config.access_ttl();
    let email_scope = scope.split_whitespace().any(|item| item == "email");
    let profile_scope = scope.split_whitespace().any(|item| item == "profile");
    let access = AccessClaims {
        iss: state.config.server.issuer.clone(),
        sub: user_id.into(),
        aud: client_id.into(),
        exp: access_exp as usize,
        iat: timestamp as usize,
        jti: ids::new("jti"),
        sid: session_id.into(),
        scope: scope.into(),
        email: email_scope.then(|| user.0.clone()),
        email_verified: email_scope.then_some(user.2 != 0),
    };
    let id = IdClaims {
        iss: state.config.server.issuer.clone(),
        sub: user_id.into(),
        aud: client_id.into(),
        exp: access_exp as usize,
        iat: timestamp as usize,
        auth_time: timestamp as usize,
        sid: session_id.into(),
        nonce,
        email: email_scope.then_some(user.0),
        email_verified: email_scope.then_some(user.2 != 0),
        name: profile_scope.then_some(user.1),
    };
    let access_token = state.keys.sign(&access).map_err(AppError::from)?;
    let id_token = state.keys.sign(&id).map_err(AppError::from)?;
    let refresh_token = random_token(48);
    let refresh_id = ids::new("rft");
    let family_id = rotation
        .map(|item| item.0.to_owned())
        .unwrap_or_else(|| ids::new("fam"));
    let previous_id = rotation.map(|item| item.1);
    sqlx::query("INSERT INTO refresh_tokens (id, session_id, user_id, client_id, scope, family_id, token_hash, previous_id, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
        .bind(refresh_id).bind(session_id).bind(user_id).bind(client_id).bind(scope).bind(family_id)
        .bind(hash_token(&refresh_token)).bind(previous_id).bind(timestamp).bind(timestamp + state.config.refresh_ttl())
        .execute(&state.db).await?;
    state.metrics.tokens_issued.fetch_add(1, Ordering::Relaxed);
    Ok(json!({
        "token_type": "Bearer",
        "access_token": access_token,
        "id_token": id_token,
        "refresh_token": refresh_token,
        "expires_in": state.config.access_ttl(),
        "scope": scope,
    }))
}

pub async fn userinfo(State(state): State<AppState>, headers: HeaderMap) -> AppResult<Json<Value>> {
    let token = bearer(&headers)?;
    let claims = state
        .keys
        .verify_access(token, &state.config.server.issuer)
        .map_err(|_| AppError::unauthorized("Access token is invalid or expired."))?;
    let active: Option<(String,)> = sqlx::query_as(
        "SELECT id FROM sessions WHERE id = ? AND user_id = ? AND revoked_at IS NULL AND expires_at > ?",
    )
    .bind(&claims.sid)
    .bind(&claims.sub)
    .bind(now())
    .fetch_optional(&state.db)
    .await?;
    if active.is_none() {
        return Err(AppError::unauthorized(
            "The session for this access token is no longer active.",
        ));
    }
    Ok(Json(json!({
        "sub": claims.sub,
        "email": claims.email,
        "email_verified": claims.email_verified,
        "scope": claims.scope,
    })))
}

pub async fn revoke(
    State(state): State<AppState>,
    Form(form): Form<RevokeForm>,
) -> AppResult<Json<Value>> {
    let hash = hash_token(&form.token);
    let token: Option<(String, String)> =
        sqlx::query_as("SELECT family_id, user_id FROM refresh_tokens WHERE token_hash = ?")
            .bind(hash)
            .fetch_optional(&state.db)
            .await?;
    if let Some((family, user_id)) = token {
        revoke_family(&state, &family, &user_id).await?;
    }
    Ok(Json(json!({})))
}

async fn revoke_family(state: &AppState, family_id: &str, user_id: &str) -> AppResult<()> {
    let timestamp = now();
    let mut tx = state.db.begin().await?;
    sqlx::query(
        "UPDATE refresh_tokens SET revoked_at = ? WHERE family_id = ? AND revoked_at IS NULL",
    )
    .bind(timestamp)
    .bind(family_id)
    .execute(&mut *tx)
    .await?;
    sqlx::query("UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND id IN (SELECT session_id FROM refresh_tokens WHERE family_id = ?)")
        .bind(timestamp).bind(user_id).bind(family_id).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(())
}

fn bearer(headers: &HeaderMap) -> AppResult<&str> {
    headers
        .get("authorization")
        .and_then(|header| header.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .ok_or_else(|| AppError::unauthorized("A Bearer access token is required."))
}

fn validate_scope(scope: &str) -> AppResult<()> {
    let allowed = ["openid", "profile", "email", "offline_access"];
    if !scope.split_whitespace().all(|item| allowed.contains(&item))
        || !scope.split_whitespace().any(|item| item == "openid")
    {
        return Err(AppError::bad_request(
            "invalid_scope",
            "Scopes must include openid and may use profile, email, and offline_access.",
        ));
    }
    Ok(())
}

fn default_scope() -> String {
    "openid profile email offline_access".into()
}

#[allow(dead_code)]
fn sha256_base64(value: &str) -> String {
    use sha2::{Digest, Sha256};
    URL_SAFE_NO_PAD.encode(Sha256::digest(value.as_bytes()))
}
