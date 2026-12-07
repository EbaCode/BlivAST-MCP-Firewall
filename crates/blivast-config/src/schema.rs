use std::path::{Path, PathBuf};

use serde::Deserialize;
use thiserror::Error;

/// Supported config schema version.
const SUPPORTED_VERSION: u32 = 1;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("cannot read config {0}: {1}")]
    Io(PathBuf, String),
    #[error("invalid YAML: {0}")]
    Parse(String),
    #[error("unsupported config version {found}; this build supports {supported}")]
    Version { found: u32, supported: u32 },
    #[error("server '{0}' has an empty cmd")]
    EmptyCmd(String),
    #[error("no servers configured")]
    NoServers,
    #[error("server '{0}': invalid injection.ml: {1}")]
    InvalidMl(String, &'static str),
    #[error("server '{0}': transport '{1}' requires {2}")]
    TransportFields(String, &'static str, &'static str),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    Enforce,
    Monitor,
}

fn default_true() -> bool {
    true
}
fn default_threshold() -> u32 {
    10
}

fn default_ml_threshold() -> f32 {
    0.5
}

/// Optional local ML injection classifier (F2.5). Absent => regex-only (F2).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MlConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub model_path: PathBuf,
    /// Defaults to `tokenizer.json` next to the model when absent.
    #[serde(default)]
    pub tokenizer_path: Option<PathBuf>,
    #[serde(default = "default_ml_threshold")]
    pub threshold: f32,
}

/// What to do when injection is detected in a server→agent payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    /// Deny the whole message (JSON-RPC error). The default.
    #[default]
    Block,
    /// Strip the flagged content and forward a cleaned message instead.
    Sanitize,
}

/// Optional prompt-injection detection (F2). Absent ⇒ detection off.
///
/// `deny_unknown_fields`: a typo'd key (e.g. `treshold`) must be a hard error,
/// not silently ignored — silently dropping a key could disable detection.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InjectionCfg {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_threshold")]
    pub threshold: u32,
    #[serde(default)]
    pub extra_signatures: Option<PathBuf>,
    #[serde(default)]
    pub action: Action,
    #[serde(default)]
    pub ml: Option<MlConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyCfg {
    pub mode: Mode,
    #[serde(default)]
    pub allow_tools: Option<Vec<String>>,
    #[serde(default)]
    pub deny_paths: Vec<String>,
    #[serde(default)]
    pub injection: Option<InjectionCfg>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Transport {
    #[default]
    Stdio,
    Http,
}

/// Agent→BlivAST authentication (http transport only). When set, a request
/// must carry `Authorization: Bearer <token>` with a listed token.
#[derive(Debug, Clone, Deserialize)]
pub struct AuthCfg {
    pub bearer_tokens: Vec<String>,
}

/// TLS termination at the gateway (http transport only).
#[derive(Debug, Clone, Deserialize)]
pub struct TlsCfg {
    pub cert: PathBuf,
    pub key: PathBuf,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ServerCfg {
    pub name: String,
    #[serde(default)]
    pub transport: Transport,
    #[serde(default)]
    pub cmd: Vec<String>,
    /// Upstream MCP endpoint (http transport only).
    #[serde(default)]
    pub url: Option<String>,
    /// Local bind address the agent connects to (http transport only).
    #[serde(default)]
    pub listen: Option<String>,
    #[serde(default)]
    pub auth: Option<AuthCfg>,
    #[serde(default)]
    pub tls: Option<TlsCfg>,
    pub policy: PolicyCfg,
}

/// Optional remote audit forwarding (SIEM / webhook).
#[derive(Debug, Clone, Deserialize)]
pub struct WebhookCfg {
    pub url: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AuditCfg {
    pub path: PathBuf,
    #[serde(default)]
    pub hash_chain: bool,
    #[serde(default)]
    pub webhook: Option<WebhookCfg>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Config {
    pub version: u32,
    pub servers: Vec<ServerCfg>,
    pub audit: AuditCfg,
}

impl Config {
    /// Load and validate a config from a YAML file. Fails closed: any error
    /// means the proxy must refuse to start rather than run unprotected.
    pub fn load(path: &Path) -> Result<Config, ConfigError> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| ConfigError::Io(path.to_path_buf(), e.to_string()))?;
        let cfg: Config =
            serde_yaml::from_str(&text).map_err(|e| ConfigError::Parse(e.to_string()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    fn validate(&self) -> Result<(), ConfigError> {
        if self.version != SUPPORTED_VERSION {
            return Err(ConfigError::Version {
                found: self.version,
                supported: SUPPORTED_VERSION,
            });
        }
        if self.servers.is_empty() {
            return Err(ConfigError::NoServers);
        }
        for s in &self.servers {
            if let Some(ml) = s.policy.injection.as_ref().and_then(|i| i.ml.as_ref()) {
                if ml.enabled {
                    if !(0.0..=1.0).contains(&ml.threshold) {
                        return Err(ConfigError::InvalidMl(
                            s.name.clone(),
                            "threshold must be within 0.0..=1.0",
                        ));
                    }
                    if ml.model_path.as_os_str().is_empty() {
                        return Err(ConfigError::InvalidMl(
                            s.name.clone(),
                            "model_path must be non-empty",
                        ));
                    }
                }
            }
            match s.transport {
                Transport::Stdio => {
                    if s.cmd.is_empty() {
                        return Err(ConfigError::EmptyCmd(s.name.clone()));
                    }
                    if s.url.is_some() || s.listen.is_some() {
                        return Err(ConfigError::TransportFields(
                            s.name.clone(),
                            "stdio",
                            "no url/listen",
                        ));
                    }
                    if s.auth.is_some() || s.tls.is_some() {
                        return Err(ConfigError::TransportFields(
                            s.name.clone(),
                            "stdio",
                            "no auth/tls (http only)",
                        ));
                    }
                }
                Transport::Http => {
                    let (Some(url), Some(listen)) = (&s.url, &s.listen) else {
                        return Err(ConfigError::TransportFields(
                            s.name.clone(),
                            "http",
                            "url and listen",
                        ));
                    };
                    if !s.cmd.is_empty() {
                        return Err(ConfigError::TransportFields(
                            s.name.clone(),
                            "http",
                            "no cmd",
                        ));
                    }
                    if listen.parse::<std::net::SocketAddr>().is_err() {
                        return Err(ConfigError::TransportFields(
                            s.name.clone(),
                            "http",
                            "a valid listen socket address (host:port)",
                        ));
                    }
                    if !(url.starts_with("http://") || url.starts_with("https://")) {
                        return Err(ConfigError::TransportFields(
                            s.name.clone(),
                            "http",
                            "an http(s) url",
                        ));
                    }
                    if let Some(auth) = &s.auth {
                        if auth.bearer_tokens.is_empty()
                            || auth.bearer_tokens.iter().any(|t| t.trim().len() < 8)
                        {
                            return Err(ConfigError::TransportFields(
                                s.name.clone(),
                                "http",
                                "non-empty bearer tokens of at least 8 chars",
                            ));
                        }
                    }
                }
            }
        }
        Ok(())
    }
}
