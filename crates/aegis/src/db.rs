use std::{path::Path, str::FromStr, time::Duration};

use anyhow::{Context, Result};
use serde_json::json;
use sqlx::{
    SqlitePool,
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions},
};

use crate::{config::Config, ids, state::now};

pub async fn connect(data_dir: &Path, config: &Config) -> Result<SqlitePool> {
    std::fs::create_dir_all(data_dir)?;
    let database_path = data_dir.join("aegis.db");
    let options = SqliteConnectOptions::from_str(&format!("sqlite://{}", database_path.display()))?
        .create_if_missing(true)
        .foreign_keys(true)
        .busy_timeout(Duration::from_secs(5))
        .journal_mode(SqliteJournalMode::Wal);
    let pool = SqlitePoolOptions::new()
        .max_connections(10)
        .connect_with(options)
        .await
        .context("failed to open SQLite database")?;
    sqlx::migrate!("./migrations")
        .run(&pool)
        .await
        .context("failed to apply database migrations")?;
    seed_applications(&pool, config).await?;
    Ok(pool)
}

pub async fn seed_applications(pool: &SqlitePool, config: &Config) -> Result<()> {
    for app in &config.applications {
        let client_id = format!("app_{}", app.id);
        let existing: Option<(String,)> =
            sqlx::query_as("SELECT id FROM applications WHERE client_id = ?")
                .bind(&client_id)
                .fetch_optional(pool)
                .await?;
        if let Some((id,)) = existing {
            sqlx::query("UPDATE applications SET name = ?, application_type = ?, redirect_uris = ?, allowed_origins = ? WHERE id = ?")
                .bind(&app.name)
                .bind(&app.application_type)
                .bind(json!(app.redirect_uris).to_string())
                .bind(json!(app.allowed_origins).to_string())
                .bind(id)
                .execute(pool).await?;
        } else {
            sqlx::query("INSERT INTO applications (id, name, client_id, application_type, redirect_uris, allowed_origins, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)")
                .bind(ids::new("app"))
                .bind(&app.name)
                .bind(client_id)
                .bind(&app.application_type)
                .bind(json!(app.redirect_uris).to_string())
                .bind(json!(app.allowed_origins).to_string())
                .bind(now())
                .execute(pool).await?;
        }
    }
    Ok(())
}

pub async fn schema_version(pool: &SqlitePool) -> Result<i64> {
    let version: Option<(i64,)> = sqlx::query_as("SELECT MAX(version) FROM _sqlx_migrations")
        .fetch_optional(pool)
        .await?;
    Ok(version.map(|row| row.0).unwrap_or_default())
}
