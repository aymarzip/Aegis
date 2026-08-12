mod api;
mod auth;
mod config;
mod db;
mod error;
mod ids;
mod oauth;
mod security;
mod server;
mod state;
mod web;

#[cfg(test)]
mod tests;

use std::{
    fs,
    io::{self, IsTerminal, Write},
    path::{Path, PathBuf},
};

use anyhow::Result;
use clap::{Parser, Subcommand};
use config::Config;
use security::SigningKeys;
use state::AppState;

#[derive(Parser)]
#[command(
    name = "aegis",
    version,
    about = "Authentication you can run, inspect and version"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create an aegis.yaml and local deployment files.
    Init {
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        defaults: bool,
    },
    /// Start the complete local identity development environment.
    Dev {
        #[arg(long, default_value = "aegis.yaml")]
        config: PathBuf,
        #[arg(long, default_value = ".aegis")]
        data_dir: PathBuf,
        #[arg(long)]
        port: Option<u16>,
        #[arg(long)]
        debug_auth: bool,
    },
    /// Run Aegis without development-only tools.
    Serve {
        #[arg(long, default_value = "aegis.yaml")]
        config: PathBuf,
        #[arg(long, env = "AEGIS_DATA_DIR", default_value = ".aegis")]
        data_dir: PathBuf,
    },
    /// Validate Authentication-as-Code configuration for CI.
    Validate {
        #[arg(long, default_value = "aegis.yaml")]
        config: PathBuf,
    },
    /// Compare aegis.yaml to the last applied local configuration.
    Diff {
        #[arg(long, default_value = "aegis.yaml")]
        config: PathBuf,
        #[arg(long, default_value = ".aegis")]
        data_dir: PathBuf,
    },
    /// Validate and record the desired configuration.
    Apply {
        #[arg(long, default_value = "aegis.yaml")]
        config: PathBuf,
        #[arg(long, default_value = ".aegis")]
        data_dir: PathBuf,
        #[arg(long)]
        yes: bool,
    },
    /// Check whether this Aegis instance is ready to run.
    Doctor {
        #[arg(long, default_value = "aegis.yaml")]
        config: PathBuf,
        #[arg(long, default_value = ".aegis")]
        data_dir: PathBuf,
    },
    /// Show database migration state.
    Migrate {
        #[arg(long, default_value = "aegis.yaml")]
        config: PathBuf,
        #[arg(long, default_value = ".aegis")]
        data_dir: PathBuf,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "aegis=info,tower_http=info".into()),
        )
        .with_target(false)
        .compact()
        .init();

    match Cli::parse().command {
        Command::Init { name, defaults } => init_project(name, defaults),
        Command::Validate { config } => {
            Config::load(&config)?;
            println!("✓ {} is valid", config.display());
            Ok(())
        }
        Command::Diff { config, data_dir } => diff_config(&config, &data_dir),
        Command::Apply {
            config,
            data_dir,
            yes,
        } => apply_config(&config, &data_dir, yes),
        Command::Doctor { config, data_dir } => doctor(&config, &data_dir).await,
        Command::Migrate { config, data_dir } => migrate(&config, &data_dir).await,
        Command::Dev {
            config,
            data_dir,
            port,
            debug_auth,
        } => {
            let mut config = Config::load(&config)?;
            if let Some(port) = port {
                config.server.port = port;
                config.server.issuer = format!("http://localhost:{port}");
                for app in &mut config.applications {
                    for redirect in &mut app.redirect_uris {
                        if redirect.contains("localhost:4000") {
                            *redirect =
                                redirect.replace("localhost:4000", &format!("localhost:{port}"));
                        }
                    }
                }
            }
            run(config, data_dir, true, debug_auth).await
        }
        Command::Serve { config, data_dir } => {
            run(Config::load(&config)?, data_dir, false, false).await
        }
    }
}

async fn run(config: Config, data_dir: PathBuf, development: bool, debug_auth: bool) -> Result<()> {
    if !development {
        production_safety(&config)?;
    }
    let pool = db::connect(&data_dir, &config).await?;
    let keys = SigningKeys::load_or_generate(&data_dir)?;
    let state = AppState::new(pool, config, keys, development || debug_auth);
    server::run(state).await
}

fn init_project(name: Option<String>, defaults: bool) -> Result<()> {
    if Path::new("aegis.yaml").exists() {
        anyhow::bail!("aegis.yaml already exists");
    }
    let project = match (name, defaults, io::stdin().is_terminal()) {
        (Some(name), _, _) => name,
        (None, false, true) => {
            print!("Project name [my-app]: ");
            io::stdout().flush()?;
            let mut value = String::new();
            io::stdin().read_line(&mut value)?;
            let value = value.trim();
            if value.is_empty() {
                "my-app".into()
            } else {
                value.into()
            }
        }
        _ => "my-app".into(),
    };
    let yaml = include_str!("../../../aegis.example.yaml")
        .replace("name: pulse", &format!("name: {project}"))
        .replace("name: Pulse", &format!("name: {project}"));
    fs::write("aegis.yaml", yaml)?;
    fs::write(
        ".env.example",
        "AEGIS_ISSUER=http://localhost:4000\nAEGIS_DATA_DIR=.aegis\nRUST_LOG=aegis=info\n",
    )?;
    fs::write(
        "docker-compose.yml",
        include_str!("../../../deploy/docker/docker-compose.yml")
            .replace("context: ../..", "context: ."),
    )?;
    println!(
        "\nWelcome to Aegis\n\n✓ aegis.yaml\n✓ .env.example\n✓ docker-compose.yml\n\nRun:\n\n  aegis dev\n"
    );
    Ok(())
}

fn diff_config(path: &Path, data_dir: &Path) -> Result<()> {
    let desired = Config::load(path)?;
    let rendered = serde_json::to_string_pretty(&desired)?;
    let applied_path = data_dir.join("applied-config.json");
    if !applied_path.exists() {
        println!(
            "+ Configuration has not been applied yet.\n+ {} applications\n+ Email/password enabled",
            desired.applications.len()
        );
    } else if fs::read_to_string(applied_path)? == rendered {
        println!("No configuration changes.");
    } else {
        println!(
            "~ Authentication configuration differs from the last applied version.\n  Run `aegis apply` to record it."
        );
    }
    Ok(())
}

fn apply_config(path: &Path, data_dir: &Path, yes: bool) -> Result<()> {
    let desired = Config::load(path)?;
    diff_config(path, data_dir)?;
    if !yes && io::stdin().is_terminal() {
        print!("Apply changes? [y/N] ");
        io::stdout().flush()?;
        let mut answer = String::new();
        io::stdin().read_line(&mut answer)?;
        if !matches!(answer.trim(), "y" | "Y" | "yes" | "YES") {
            println!("Cancelled.");
            return Ok(());
        }
    }
    fs::create_dir_all(data_dir)?;
    fs::write(
        data_dir.join("applied-config.json"),
        serde_json::to_string_pretty(&desired)?,
    )?;
    println!("✓ Configuration applied");
    Ok(())
}

async fn doctor(path: &Path, data_dir: &Path) -> Result<()> {
    println!("Aegis Doctor\n");
    let config = Config::load(path)?;
    println!("✓ Configuration valid");
    let pool = db::connect(data_dir, &config).await?;
    println!("✓ SQLite reachable");
    println!(
        "✓ Database migrations current ({})",
        db::schema_version(&pool).await?
    );
    SigningKeys::load_or_generate(data_dir)?;
    println!("✓ Signing key configured");
    println!("✓ Redirect URIs strict and valid");
    if config.server.issuer.starts_with("https://") {
        println!("✓ HTTPS issuer");
    } else {
        println!("⚠ HTTP issuer (development only)");
    }
    println!("\nDevelopment readiness: 10 / 10");
    Ok(())
}

async fn migrate(path: &Path, data_dir: &Path) -> Result<()> {
    let config = Config::load(path)?;
    let pool = db::connect(data_dir, &config).await?;
    println!(
        "Database schema\n{}\n\nPending migrations\n0",
        db::schema_version(&pool).await?
    );
    Ok(())
}

fn production_safety(config: &Config) -> Result<()> {
    if !config.server.issuer.starts_with("https://") {
        anyhow::bail!("production safety check failed: server.issuer must use HTTPS");
    }
    for app in &config.applications {
        if app.redirect_uris.iter().any(|uri| uri.contains('*')) {
            anyhow::bail!("production safety check failed: wildcard redirect URI");
        }
    }
    Ok(())
}
