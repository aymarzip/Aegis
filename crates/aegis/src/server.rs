use std::{net::SocketAddr, sync::atomic::Ordering};

use anyhow::{Context, Result};
use axum::{
    Router,
    extract::{Request, State},
    http::{HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Redirect, Response},
    routing::{delete, get, post},
};
use tower_http::{sensitive_headers::SetSensitiveRequestHeadersLayer, trace::TraceLayer};

use crate::{api, auth, oauth, state::AppState, web};

pub async fn run(state: AppState) -> Result<()> {
    let app = router(state.clone());
    let address: SocketAddr =
        format!("{}:{}", state.config.server.bind, state.config.server.port).parse()?;
    let listener = tokio::net::TcpListener::bind(address)
        .await
        .with_context(|| format!("could not bind {address}"))?;

    if state.development {
        println!("\n  Aegis v{}\n", env!("CARGO_PKG_VERSION"));
        println!("  ✓ Database         SQLite");
        println!("  ✓ Identity Server  {}", state.config.server.issuer);
        println!(
            "  ✓ Console          {}/console",
            state.config.server.issuer
        );
        println!(
            "  ✓ Mailbox          {}/mailbox",
            state.config.server.issuer
        );
        println!(
            "  ✓ Playground       {}/playground",
            state.config.server.issuer
        );
        println!(
            "\n  Application\n  {}\n\n  Client ID\n  app_{}\n",
            state.config.project.name,
            state
                .config
                .applications
                .first()
                .map(|app| app.id.as_str())
                .unwrap_or("web")
        );
        if state.config.server.port == 4000 {
            spawn_alias(4001, format!("{}/console", state.config.server.issuer));
            spawn_alias(4002, format!("{}/mailbox", state.config.server.issuer));
            spawn_alias(4003, format!("{}/playground", state.config.server.issuer));
        }
    }
    tracing::info!(%address, "Aegis listening");
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown())
        .await?;
    Ok(())
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/", get(web::root))
        .route("/health", get(health))
        .route("/ready", get(ready))
        .route("/metrics", get(metrics))
        .route("/.well-known/openid-configuration", get(oauth::discovery))
        .route("/.well-known/jwks.json", get(oauth::jwks))
        .route("/oauth/authorize", get(oauth::authorize))
        .route("/oauth/token", post(oauth::token))
        .route("/oauth/userinfo", get(oauth::userinfo))
        .route("/oauth/revoke", post(oauth::revoke))
        .route("/auth/sign-in", get(web::sign_in_page).post(web::sign_in))
        .route("/auth/sign-up", get(web::sign_up_page).post(web::sign_up))
        .route(
            "/auth/forgot-password",
            get(web::forgot_page).post(web::forgot),
        )
        .route(
            "/auth/reset-password",
            get(web::reset_page).post(web::reset),
        )
        .route("/auth/verify", get(web::verify_page))
        .route("/api/v1/auth/register", post(auth::register))
        .route("/api/v1/auth/login", post(auth::login))
        .route("/api/v1/auth/logout", post(auth::logout))
        .route("/api/v1/auth/logout-all", post(auth::logout_all))
        .route("/api/v1/auth/change-password", post(auth::change_password))
        .route("/api/v1/auth/forgot-password", post(auth::forgot))
        .route("/api/v1/auth/reset-password", post(auth::reset))
        .route("/api/v1/auth/me", get(auth::me))
        .route("/api/v1/dashboard", get(api::dashboard))
        .route("/api/v1/users", get(api::users))
        .route("/api/v1/sessions", get(api::sessions))
        .route("/api/v1/sessions/{id}", delete(api::revoke_session))
        .route(
            "/api/v1/applications",
            get(api::applications).post(api::create_application),
        )
        .route("/api/v1/mailbox", get(api::mailbox))
        .route("/api/v1/audit", get(api::audit))
        .route("/api/v1/traces", get(api::traces))
        .fallback(web::static_asset)
        .layer(SetSensitiveRequestHeadersLayer::new(std::iter::once(
            header::AUTHORIZATION,
        )))
        .layer(TraceLayer::new_for_http())
        .layer(middleware::from_fn(security_headers))
        .layer(middleware::from_fn_with_state(state.clone(), count_request))
        .with_state(state)
}

async fn health() -> impl IntoResponse {
    (StatusCode::OK, "ok")
}

async fn ready(State(state): State<AppState>) -> impl IntoResponse {
    match sqlx::query("SELECT 1").execute(&state.db).await {
        Ok(_) => (StatusCode::OK, "ready"),
        Err(_) => (StatusCode::SERVICE_UNAVAILABLE, "database unavailable"),
    }
}

async fn metrics(State(state): State<AppState>) -> impl IntoResponse {
    (
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        state.metrics_text(),
    )
}

async fn count_request(State(state): State<AppState>, request: Request, next: Next) -> Response {
    state.metrics.requests.fetch_add(1, Ordering::Relaxed);
    next.run(request).await
}

async fn security_headers(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("strict-origin-when-cross-origin"),
    );
    headers.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static("default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn spawn_alias(port: u16, target: String) {
    tokio::spawn(async move {
        let Ok(listener) = tokio::net::TcpListener::bind(("127.0.0.1", port)).await else {
            tracing::warn!(port, "development alias port is unavailable");
            return;
        };
        let app = Router::new().fallback(move || {
            let destination = target.clone();
            async move { Redirect::temporary(&destination) }
        });
        if let Err(error) = axum::serve(listener, app).await {
            tracing::warn!(%error, port, "development alias stopped");
        }
    });
}

async fn shutdown() {
    let _ = tokio::signal::ctrl_c().await;
    tracing::info!("shutdown signal received");
}
