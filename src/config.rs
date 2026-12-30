//! YAML configuration → policy engine.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;

use http::header::HeaderName;
use serde::Deserialize;

use crate::aws_sigv4::AwsSigner;
use crate::github_app::GithubApp;
use crate::policy::{Action, Engine, Fallback, Matcher, Policy, ValueTemplate};

#[derive(Debug, Deserialize)]
#[serde(default)]
pub struct Config {
    /// Listen address of the proxy.
    pub listen: String,
    /// CA certificate path (PEM). Generated if missing.
    pub ca_cert: PathBuf,
    /// CA private key path (PEM). Generated if missing.
    pub ca_key: PathBuf,
    /// Extra upstream CA certificates (PEM), added to the webpki root store
    /// used to verify origin servers. Relative to the config file.
    pub upstream_ca: Option<PathBuf>,
    /// What to do when no policy matches: `passthrough` (default) or `block`.
    pub fallback: String,
    pub helpers: HelpersConfig,
    /// First matching policy wins.
    pub policies: Vec<PolicyConfig>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct HelpersConfig {
    pub github_apps: HashMap<String, GithubAppConfig>,
    pub aws_sigv4: HashMap<String, AwsConfig>,
}

#[derive(Debug, Deserialize)]
pub struct GithubAppConfig {
    pub app_id: u64,
    pub installation_id: u64,
    /// PKCS#8 PEM file, relative to the config file.
    pub private_key_file: Option<PathBuf>,
    /// Inline PKCS#8 PEM (alternative to `private_key_file`).
    pub private_key: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct AwsConfig {
    pub access_key: String,
    pub secret_key: String,
    pub region: String,
    pub service: String,
    pub session_token: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct PolicyConfig {
    pub r#match: MatchConfig,
    pub action: ActionConfig,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct MatchConfig {
    /// Host suffix (exact or subdomain). Omitted = any host.
    pub host: Option<String>,
    /// Exact header values; `"*"` = must be present.
    pub headers: HashMap<String, String>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub enum ActionConfig {
    Block { block: bool },
    Modify { modify: HashMap<String, String> },
    Sign { aws_sigv4: String },
}

impl Default for Config {
    fn default() -> Self {
        Self {
            listen: "127.0.0.1:3000".into(),
            ca_cert: "ca.pem".into(),
            ca_key: "ca-key.pem".into(),
            upstream_ca: None,
            fallback: "passthrough".into(),
            helpers: HelpersConfig::default(),
            policies: Vec::new(),
        }
    }
}

fn invalid(msg: impl Into<String>) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, msg.into())
}

impl Config {
    /// Load from `path`; if the file is missing, write an example and use defaults.
    pub fn load(path: &Path) -> std::io::Result<(Self, PathBuf)> {
        match std::fs::read_to_string(path) {
            Ok(text) => {
                let config: Self =
                    serde_yaml::from_str(&text).map_err(|e| invalid(e.to_string()))?;
                let dir = path
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .map(Path::to_path_buf)
                    .unwrap_or_else(|| PathBuf::from("."));
                Ok((config, dir))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                std::fs::write(path, EXAMPLE)?;
                tracing::info!(path = %path.display(), "wrote example config");
                Ok((Self::default(), PathBuf::from(".")))
            }
            Err(e) => Err(e),
        }
    }

    pub fn build_engine(
        &self,
        config_dir: &Path,
        upstream_tls: Arc<rustls::ClientConfig>,
    ) -> std::io::Result<Engine> {
        let mut engine = Engine {
            fallback: match self.fallback.as_str() {
                "passthrough" => Fallback::PassThrough,
                "block" => Fallback::Block,
                other => {
                    return Err(invalid(format!(
                        "fallback must be passthrough|block, got {other:?}"
                    )))
                }
            },
            ..Engine::default()
        };

        for (name, ghc) in &self.helpers.github_apps {
            let pem = match (&ghc.private_key, &ghc.private_key_file) {
                (Some(inline), _) => inline.clone(),
                (None, Some(file)) => {
                    let path = if file.is_absolute() {
                        file.clone()
                    } else {
                        config_dir.join(file)
                    };
                    std::fs::read_to_string(&path).map_err(|e| {
                        invalid(format!("github_app {name:?}: {}: {e}", path.display()))
                    })?
                }
                (None, None) => {
                    return Err(invalid(format!(
                        "github_app {name:?}: needs private_key or private_key_file"
                    )))
                }
            };
            let app = GithubApp::new(ghc.app_id, ghc.installation_id, &pem, upstream_tls.clone())
                .map_err(|e| invalid(format!("github_app {name:?}: {e}")))?;
            engine.github.insert(name.clone(), app);
        }
        for (name, awsc) in &self.helpers.aws_sigv4 {
            engine.aws.insert(
                name.clone(),
                AwsSigner {
                    access_key: awsc.access_key.clone(),
                    secret_key: awsc.secret_key.clone(),
                    region: awsc.region.clone(),
                    service: awsc.service.clone(),
                    session_token: awsc.session_token.clone(),
                },
            );
        }

        for (i, pc) in self.policies.iter().enumerate() {
            let matcher = Matcher {
                host: pc.r#match.host.clone(),
                headers: pc
                    .r#match
                    .headers
                    .iter()
                    .map(|(k, v)| {
                        HeaderName::from_str(k)
                            .map(|n| (n, v.clone()))
                            .map_err(|e| invalid(format!("policy #{i} match header {k:?}: {e}")))
                    })
                    .collect::<std::io::Result<Vec<_>>>()?,
            };
            let action = match &pc.action {
                ActionConfig::Block { block } if *block => Action::Block,
                ActionConfig::Block { .. } => {
                    return Err(invalid(format!("policy #{i}: `block` must be true")))
                }
                ActionConfig::Modify { modify } => Action::Modify(
                    modify
                        .iter()
                        .map(|(k, v)| {
                            Ok((
                                HeaderName::from_str(k).map_err(|e| {
                                    invalid(format!("policy #{i} header {k:?}: {e}"))
                                })?,
                                ValueTemplate::parse(v).map_err(|e| {
                                    invalid(format!("policy #{i} header {k:?}: {e}"))
                                })?,
                            ))
                        })
                        .collect::<std::io::Result<Vec<_>>>()?,
                ),
                ActionConfig::Sign { aws_sigv4 } => {
                    if !engine.aws.contains_key(aws_sigv4) {
                        return Err(invalid(format!(
                            "policy #{i}: unknown aws_sigv4 helper {aws_sigv4:?}"
                        )));
                    }
                    Action::AwsSigV4(aws_sigv4.clone())
                }
            };
            engine.policies.push(Policy { matcher, action });
        }
        Ok(engine)
    }
}

const EXAMPLE: &str = r#"# mitmproxy-rs configuration
listen: 127.0.0.1:3000
ca_cert: ca.pem
ca_key: ca-key.pem

# No policy matches: passthrough (default) or block.
fallback: passthrough

helpers:
  github_apps:
    # myapp:
    #   app_id: 123456
    #   installation_id: 9876543
    #   private_key_file: myapp.pem   # PKCS#8, relative to this file
  aws_sigv4:
    # myaws:
    #   access_key: AKIA...
    #   secret_key: ...
    #   region: eu-west-1
    #   service: execute-api
    #   session_token: ~   # optional

# First matching policy wins.
policies: []
  # - match:
  #     host: api.github.com
  #     headers:
  #       Authorization: "Bearer placeholder"
  #   action:
  #     modify:
  #       Authorization: "Bearer ${github_app:myapp}"
  # - match:
  #     host: abc123.execute-api.eu-west-1.amazonaws.com
  #   action:
  #     aws_sigv4: myaws
  # - match:
  #     host: ads.example.com
  #     headers: {}          # omit headers to also block at CONNECT time
  #   action:
  #     block: true
"#;
