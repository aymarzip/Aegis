use std::{fs, path::Path};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    #[serde(default = "default_version")]
    pub version: String,
    #[serde(default)]
    pub project: ProjectConfig,
    #[serde(default)]
    pub server: ServerConfig,
    #[serde(default = "default_applications")]
    pub applications: Vec<ApplicationConfig>,
    #[serde(default)]
    pub authentication: AuthenticationConfig,
    #[serde(default)]
    pub mfa: MfaConfig,
    #[serde(default)]
    pub sessions: SessionConfig,
    #[serde(default)]
    pub security: SecurityConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectConfig {
    #[serde(default = "default_project_name")]
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    #[serde(default = "default_issuer")]
    pub issuer: String,
    #[serde(default = "default_bind")]
    pub bind: String,
    #[serde(default = "default_port")]
    pub port: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApplicationConfig {
    pub id: String,
    #[serde(default = "default_application_name")]
    pub name: String,
    #[serde(rename = "type", default = "default_application_type")]
    pub application_type: String,
    #[serde(default = "default_redirects")]
    pub redirect_uris: Vec<String>,
    #[serde(default)]
    pub allowed_origins: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AuthenticationConfig {
    #[serde(default)]
    pub email_password: EmailPasswordConfig,
    #[serde(default)]
    pub passkeys: FeatureToggle,
    #[serde(default)]
    pub providers: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmailPasswordConfig {
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default = "default_verification")]
    pub email_verification: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FeatureToggle {
    #[serde(default)]
    pub enabled: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MfaConfig {
    #[serde(default)]
    pub totp: FeatureToggle,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionConfig {
    #[serde(default = "default_access_ttl")]
    pub access_token_ttl: String,
    #[serde(default = "default_refresh_ttl")]
    pub refresh_token_ttl: String,
    #[serde(default = "default_session_ttl")]
    pub session_ttl: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityConfig {
    #[serde(default = "yes")]
    pub refresh_rotation: bool,
    #[serde(default = "yes")]
    pub csrf: bool,
    #[serde(default = "default_login_rate")]
    pub login_rate_limit_per_minute: u32,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            version: default_version(),
            project: ProjectConfig::default(),
            server: ServerConfig::default(),
            applications: default_applications(),
            authentication: AuthenticationConfig::default(),
            mfa: MfaConfig::default(),
            sessions: SessionConfig::default(),
            security: SecurityConfig::default(),
        }
    }
}

impl Default for ProjectConfig {
    fn default() -> Self {
        Self {
            name: default_project_name(),
        }
    }
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            issuer: default_issuer(),
            bind: default_bind(),
            port: default_port(),
        }
    }
}

impl Default for EmailPasswordConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            email_verification: default_verification(),
        }
    }
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            access_token_ttl: default_access_ttl(),
            refresh_token_ttl: default_refresh_ttl(),
            session_ttl: default_session_ttl(),
        }
    }
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            refresh_rotation: true,
            csrf: true,
            login_rate_limit_per_minute: 10,
        }
    }
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = fs::read_to_string(path)
            .with_context(|| format!("failed to read {}", path.display()))?;
        let mut config: Self = serde_yaml::from_str(&raw)
            .with_context(|| format!("invalid configuration in {}", path.display()))?;
        if let Ok(issuer) = std::env::var("AEGIS_ISSUER") {
            config.server.issuer = issuer.trim_end_matches('/').to_owned();
        }
        if let Ok(bind) = std::env::var("AEGIS_BIND") {
            config.server.bind = bind;
        }
        if let Ok(port) = std::env::var("AEGIS_PORT") {
            config.server.port = port.parse()?;
        }
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<()> {
        if self.version != "1" {
            bail!("unsupported config version: {}", self.version);
        }
        let issuer = url::Url::parse(&self.server.issuer).context("server.issuer must be a URL")?;
        if issuer.scheme() != "http" && issuer.scheme() != "https" {
            bail!("server.issuer must use http or https");
        }
        if self.applications.is_empty() {
            bail!("at least one application is required");
        }
        for app in &self.applications {
            if app.id.trim().is_empty() {
                bail!("application id cannot be empty");
            }
            if app.redirect_uris.is_empty() {
                bail!("application {} needs a redirect URI", app.id);
            }
            for redirect in &app.redirect_uris {
                let parsed = url::Url::parse(redirect).with_context(|| {
                    format!("invalid redirect URI for {}: {}", app.id, redirect)
                })?;
                if !matches!(parsed.scheme(), "http" | "https") {
                    bail!("redirect URI must use http or https: {}", redirect);
                }
                if parsed.fragment().is_some() {
                    bail!("redirect URI cannot contain a fragment: {}", redirect);
                }
                if parsed.scheme() == "http"
                    && parsed.host_str() != Some("localhost")
                    && parsed.host_str() != Some("127.0.0.1")
                {
                    bail!("non-local redirect URIs must use HTTPS: {}", redirect);
                }
            }
        }
        duration_seconds(&self.sessions.access_token_ttl)?;
        duration_seconds(&self.sessions.refresh_token_ttl)?;
        duration_seconds(&self.sessions.session_ttl)?;
        Ok(())
    }

    pub fn access_ttl(&self) -> i64 {
        duration_seconds(&self.sessions.access_token_ttl).unwrap_or(900)
    }
    pub fn refresh_ttl(&self) -> i64 {
        duration_seconds(&self.sessions.refresh_token_ttl).unwrap_or(2_592_000)
    }
    pub fn session_ttl(&self) -> i64 {
        duration_seconds(&self.sessions.session_ttl).unwrap_or(2_592_000)
    }
}

pub fn duration_seconds(value: &str) -> Result<i64> {
    let value = value.trim();
    let split = value
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(value.len());
    let number: i64 = value[..split]
        .parse()
        .with_context(|| format!("invalid duration: {value}"))?;
    let unit = &value[split..];
    let multiplier = match unit {
        "s" | "" => 1,
        "m" => 60,
        "h" => 3_600,
        "d" => 86_400,
        _ => bail!("invalid duration unit in {value}; use s, m, h, or d"),
    };
    number
        .checked_mul(multiplier)
        .context("duration is too large")
}

fn default_version() -> String {
    "1".into()
}
fn default_project_name() -> String {
    "aegis-app".into()
}
fn default_issuer() -> String {
    "http://localhost:4000".into()
}
fn default_bind() -> String {
    "127.0.0.1".into()
}
fn default_port() -> u16 {
    4000
}
fn default_application_name() -> String {
    "Web application".into()
}
fn default_application_type() -> String {
    "web".into()
}
fn default_redirects() -> Vec<String> {
    vec!["http://localhost:4000/playground/callback".into()]
}
fn default_verification() -> String {
    "required".into()
}
fn default_access_ttl() -> String {
    "15m".into()
}
fn default_refresh_ttl() -> String {
    "30d".into()
}
fn default_session_ttl() -> String {
    "30d".into()
}
fn default_login_rate() -> u32 {
    10
}
fn yes() -> bool {
    true
}
fn default_applications() -> Vec<ApplicationConfig> {
    vec![
        ApplicationConfig {
            id: "web".into(),
            name: "Playground".into(),
            application_type: "spa".into(),
            redirect_uris: default_redirects(),
            allowed_origins: vec!["http://localhost:4000".into()],
        },
        ApplicationConfig {
            id: "pulse".into(),
            name: "Pulse".into(),
            application_type: "web".into(),
            redirect_uris: vec!["http://localhost:3000/auth/callback".into()],
            allowed_origins: Vec::new(),
        },
        ApplicationConfig {
            id: "spring".into(),
            name: "Spring example".into(),
            application_type: "web".into(),
            redirect_uris: vec!["http://localhost:8080/login/oauth2/code/aegis".into()],
            allowed_origins: Vec::new(),
        },
    ]
}
