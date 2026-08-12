use std::{
    collections::{HashMap, VecDeque},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use serde_json::Value;
use sqlx::SqlitePool;
use tokio::sync::Mutex;

use crate::{config::Config, ids, security::SigningKeys};

#[derive(Clone)]
pub struct AppState {
    pub db: SqlitePool,
    pub config: Arc<Config>,
    pub keys: Arc<SigningKeys>,
    pub metrics: Arc<Metrics>,
    login_attempts: Arc<Mutex<HashMap<String, VecDeque<Instant>>>>,
    pub development: bool,
}

#[derive(Default)]
pub struct Metrics {
    pub requests: AtomicU64,
    pub logins: AtomicU64,
    pub login_failures: AtomicU64,
    pub tokens_issued: AtomicU64,
    pub refresh_reuse: AtomicU64,
}

impl AppState {
    pub fn new(db: SqlitePool, config: Config, keys: SigningKeys, development: bool) -> Self {
        Self {
            db,
            config: Arc::new(config),
            keys: Arc::new(keys),
            metrics: Arc::new(Metrics::default()),
            login_attempts: Arc::new(Mutex::new(HashMap::new())),
            development,
        }
    }

    pub async fn check_login_rate_limit(&self, key: &str) -> bool {
        let mut attempts = self.login_attempts.lock().await;
        let queue = attempts.entry(key.to_owned()).or_default();
        let cutoff = Instant::now() - Duration::from_secs(60);
        while queue.front().is_some_and(|instant| *instant < cutoff) {
            queue.pop_front();
        }
        if queue.len() >= self.config.security.login_rate_limit_per_minute as usize {
            return false;
        }
        queue.push_back(Instant::now());
        true
    }

    pub async fn audit(
        &self,
        user_id: Option<&str>,
        event: &str,
        success: bool,
        request_id: &str,
        metadata: Value,
    ) {
        let result = sqlx::query(
            "INSERT INTO audit_log (id, user_id, event, success, request_id, metadata, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)"
        )
        .bind(ids::new("evt"))
        .bind(user_id)
        .bind(event)
        .bind(success)
        .bind(request_id)
        .bind(metadata.to_string())
        .bind(now())
        .execute(&self.db)
        .await;
        if let Err(error) = result {
            tracing::error!(%error, event, "failed to write audit record");
        }
    }

    pub async fn trace(&self, request_id: &str, event: &str, detail: Value, duration_ms: i64) {
        if !self.development {
            return;
        }
        let result = sqlx::query(
            "INSERT INTO auth_traces (id, request_id, event, detail, duration_ms, created_at) VALUES (?, ?, ?, ?, ?, ?)"
        )
        .bind(ids::new("trc"))
        .bind(request_id)
        .bind(event)
        .bind(detail.to_string())
        .bind(duration_ms)
        .bind(now())
        .execute(&self.db)
        .await;
        if let Err(error) = result {
            tracing::error!(%error, "failed to write auth trace");
        }
    }

    pub fn metrics_text(&self) -> String {
        format!(
            concat!(
                "# TYPE aegis_request_total counter\n",
                "aegis_request_total {}\n",
                "# TYPE aegis_login_total counter\n",
                "aegis_login_total {}\n",
                "# TYPE aegis_login_failure_total counter\n",
                "aegis_login_failure_total {}\n",
                "# TYPE aegis_token_issue_total counter\n",
                "aegis_token_issue_total {}\n",
                "# TYPE aegis_refresh_reuse_total counter\n",
                "aegis_refresh_reuse_total {}\n",
            ),
            self.metrics.requests.load(Ordering::Relaxed),
            self.metrics.logins.load(Ordering::Relaxed),
            self.metrics.login_failures.load(Ordering::Relaxed),
            self.metrics.tokens_issued.load(Ordering::Relaxed),
            self.metrics.refresh_reuse.load(Ordering::Relaxed),
        )
    }
}

pub fn now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}
