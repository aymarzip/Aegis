use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tower::ServiceExt;

use crate::{
    auth,
    config::{Config, duration_seconds},
    db,
    security::{SigningKeys, password_hash, password_verify},
    server,
    state::AppState,
};

struct TestApp {
    state: AppState,
    router: Router,
    path: std::path::PathBuf,
}

impl TestApp {
    async fn new() -> Self {
        let path = std::env::temp_dir().join(format!("aegis-test-{}", ulid::Ulid::new()));
        let config = Config::default();
        let pool = db::connect(&path, &config).await.expect("test database");
        let keys = SigningKeys::load_or_generate(&path).expect("test keys");
        let state = AppState::new(pool, config, keys, true);
        let router = server::router(state.clone());
        Self {
            state,
            router,
            path,
        }
    }

    async fn close(self) {
        self.state.db.close().await;
        drop(self.router);
        let _ = std::fs::remove_dir_all(self.path);
    }
}

async fn json_body(response: axum::response::Response) -> Value {
    let bytes = to_bytes(response.into_body(), 1024 * 1024)
        .await
        .expect("response body");
    serde_json::from_slice(&bytes).expect("JSON body")
}

#[test]
fn parses_configuration_durations() {
    assert_eq!(duration_seconds("15m").unwrap(), 900);
    assert_eq!(duration_seconds("30d").unwrap(), 2_592_000);
    assert!(duration_seconds("12weeks").is_err());
}

#[test]
fn hashes_passwords_with_argon2() {
    let encoded = password_hash("a-strong-test-password").unwrap();
    assert!(encoded.starts_with("$argon2"));
    assert!(password_verify("a-strong-test-password", &encoded));
    assert!(!password_verify("the-wrong-password", &encoded));
}

#[tokio::test]
async fn registration_login_oidc_refresh_and_reuse_detection_work_end_to_end() {
    let app = TestApp::new().await;
    let register = Request::builder().method("POST").uri("/api/v1/auth/register")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(json!({ "email": "aymar@example.com", "password": "correct-horse-battery", "display_name": "Aymar" }).to_string())).unwrap();
    let response = app.router.clone().oneshot(register).await.unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);

    let (mail,): (String,) = sqlx::query_as("SELECT text_body FROM mailbox WHERE to_address = ?")
        .bind("aymar@example.com")
        .fetch_one(&app.state.db)
        .await
        .unwrap();
    let verification_token = mail
        .split("token=")
        .nth(1)
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap();
    auth::verify_email(&app.state, verification_token, "req_test")
        .await
        .unwrap();

    let login = Request::builder()
        .method("POST")
        .uri("/api/v1/auth/login")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({ "email": "aymar@example.com", "password": "correct-horse-battery" })
                .to_string(),
        ))
        .unwrap();
    let response = app.router.clone().oneshot(login).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let session_cookie = response
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();

    let verifier = "local-playground-verifier-that-is-long-enough-123456789";
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let query = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("response_type", "code")
        .append_pair("client_id", "app_web")
        .append_pair("redirect_uri", "http://localhost:4000/playground/callback")
        .append_pair("scope", "openid email")
        .append_pair("state", "state_test")
        .append_pair("nonce", "nonce_test")
        .append_pair("code_challenge", &challenge)
        .append_pair("code_challenge_method", "S256")
        .finish();
    let invalid_redirect_query = query.replace(
        "redirect_uri=http%3A%2F%2Flocalhost%3A4000%2Fplayground%2Fcallback",
        "redirect_uri=http%3A%2F%2Flocalhost%3A4000%2Fplayground%2Fcallback%2Fevil",
    );
    let invalid_redirect = Request::builder()
        .uri(format!("/oauth/authorize?{invalid_redirect_query}"))
        .header(header::COOKIE, &session_cookie)
        .body(Body::empty())
        .unwrap();
    let response = app.router.clone().oneshot(invalid_redirect).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        json_body(response).await["error"]["code"],
        "invalid_redirect_uri"
    );

    let authorize = Request::builder()
        .uri(format!("/oauth/authorize?{query}"))
        .header(header::COOKIE, &session_cookie)
        .body(Body::empty())
        .unwrap();
    let response = app.router.clone().oneshot(authorize).await.unwrap();
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let location = response
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap();
    let redirect = url::Url::parse(location).unwrap();
    let code = redirect
        .query_pairs()
        .find(|(key, _)| key == "code")
        .unwrap()
        .1
        .into_owned();

    let token_form = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "authorization_code")
        .append_pair("code", &code)
        .append_pair("client_id", "app_web")
        .append_pair("redirect_uri", "http://localhost:4000/playground/callback")
        .append_pair("code_verifier", verifier)
        .finish();
    let wrong_pkce_form = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "authorization_code")
        .append_pair("code", &code)
        .append_pair("client_id", "app_web")
        .append_pair("redirect_uri", "http://localhost:4000/playground/callback")
        .append_pair(
            "code_verifier",
            "wrong-verifier-that-is-still-long-enough-for-pkce",
        )
        .finish();
    let wrong_pkce = Request::builder()
        .method("POST")
        .uri("/oauth/token")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(wrong_pkce_form))
        .unwrap();
    let response = app.router.clone().oneshot(wrong_pkce).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_body(response).await["error"]["code"], "invalid_grant");

    let exchange = Request::builder()
        .method("POST")
        .uri("/oauth/token")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(token_form.clone()))
        .unwrap();
    let response = app.router.clone().oneshot(exchange).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let tokens = json_body(response).await;
    assert_eq!(tokens["token_type"], "Bearer");
    assert_eq!(tokens["scope"], "openid email");
    let id_claims: Value = serde_json::from_slice(
        &URL_SAFE_NO_PAD
            .decode(
                tokens["id_token"]
                    .as_str()
                    .unwrap()
                    .split('.')
                    .nth(1)
                    .unwrap(),
            )
            .unwrap(),
    )
    .unwrap();
    assert_eq!(id_claims["email"], "aymar@example.com");
    assert!(id_claims.get("name").is_none());
    let old_refresh = tokens["refresh_token"].as_str().unwrap();

    let reuse_code = Request::builder()
        .method("POST")
        .uri("/oauth/token")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(token_form))
        .unwrap();
    let response = app.router.clone().oneshot(reuse_code).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_body(response).await["error"]["code"], "invalid_grant");

    let userinfo = Request::builder()
        .uri("/oauth/userinfo")
        .header(
            header::AUTHORIZATION,
            format!("Bearer {}", tokens["access_token"].as_str().unwrap()),
        )
        .body(Body::empty())
        .unwrap();
    let response = app.router.clone().oneshot(userinfo).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(json_body(response).await["email"], "aymar@example.com");

    let refresh_form = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "refresh_token")
        .append_pair("client_id", "app_web")
        .append_pair("refresh_token", old_refresh)
        .finish();
    let mut attempts = Vec::new();
    for _ in 0..20 {
        let router = app.router.clone();
        let form = refresh_form.clone();
        attempts.push(tokio::spawn(async move {
            let request = Request::builder()
                .method("POST")
                .uri("/oauth/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(form))
                .unwrap();
            router.oneshot(request).await.unwrap()
        }));
    }
    let mut successes = 0;
    let mut rotated = None;
    for attempt in attempts {
        let response = attempt.await.unwrap();
        if response.status() == StatusCode::OK {
            successes += 1;
            rotated = Some(json_body(response).await);
        } else {
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        }
    }
    assert_eq!(successes, 1, "exactly one concurrent refresh must succeed");
    let rotated = rotated.unwrap();
    assert_ne!(rotated["refresh_token"], tokens["refresh_token"]);
    assert_eq!(rotated["scope"], "openid email");

    let replay_request = Request::builder()
        .method("POST")
        .uri("/oauth/token")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(refresh_form))
        .unwrap();
    let replay = app.router.clone().oneshot(replay_request).await.unwrap();
    assert_eq!(replay.status(), StatusCode::BAD_REQUEST);
    let replay_body = json_body(replay).await;
    assert_eq!(replay_body["error"]["code"], "refresh_token_reuse_detected");

    let userinfo_after_revoke = Request::builder()
        .uri("/oauth/userinfo")
        .header(
            header::AUTHORIZATION,
            format!("Bearer {}", tokens["access_token"].as_str().unwrap()),
        )
        .body(Body::empty())
        .unwrap();
    let response = app
        .router
        .clone()
        .oneshot(userinfo_after_revoke)
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    let discovery = app
        .router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/.well-known/openid-configuration")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(discovery.status(), StatusCode::OK);
    let discovery = json_body(discovery).await;
    assert_eq!(discovery["code_challenge_methods_supported"][0], "S256");

    app.close().await;
}
