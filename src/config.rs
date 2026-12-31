//! YAML configuration → policy engine.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;

use http::header::HeaderName;
use serde::Deserialize;

use crate::aws_sigv4::{AwsCredentialsSource, AwsSignerProvider};
use crate::github_app::GithubApp;
use crate::policy::{Action, Engine, Fallback, HeaderMatcher, Matcher, Policy, ValueTemplate};
use crate::vault::{ValueSource, VaultClients, VaultConfig, VaultLocation, VaultReference};

#[derive(Debug, Deserialize)]
#[serde(default)]
pub struct Config {
    /// Listen address of the proxy.
    pub listen: String,
    /// CA certificate path (PEM). Generated when both CA files are missing.
    pub ca_cert: PathBuf,
    /// CA private key path (PEM). Generated when both CA files are missing.
    pub ca_key: PathBuf,
    /// Extra upstream CA certificates (PEM), added to the webpki root store
    /// used to verify origin servers. Relative to the config file.
    pub upstream_ca: Option<PathBuf>,
    /// What to do when no policy matches: `block` (default) or `passthrough`.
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
    pub vault: HashMap<String, VaultConfig>,
}

#[derive(Debug, Deserialize)]
pub struct GithubAppConfig {
    pub app_id: ValueSource<u64>,
    pub installation_id: ValueSource<u64>,
    /// RSA PKCS#1 or PKCS#8 PEM file, relative to the config file.
    pub private_key_file: Option<PathBuf>,
    /// Inline RSA PKCS#1 or PKCS#8 PEM (alternative to `private_key_file`).
    pub private_key: Option<ValueSource<String>>,
}

#[derive(Debug, Deserialize)]
pub struct AwsConfig {
    pub access_key: Option<ValueSource<String>>,
    pub secret_key: Option<ValueSource<String>>,
    pub credentials: Option<VaultLocation>,
    pub region: ValueSource<String>,
    pub service: ValueSource<String>,
    pub session_token: Option<ValueSource<String>>,
}

#[derive(Debug, Deserialize)]
pub struct PolicyConfig {
    pub r#match: MatchConfig,
    pub action: ActionConfig,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MatchConfig {
    /// Block rules match subdomains; modifying rules require an exact host.
    pub host: Option<String>,
    pub port: Option<u16>,
    pub headers: HashMap<String, MatchHeaderConfig>,
    pub methods: Vec<String>,
    pub paths: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub enum MatchHeaderConfig {
    String(String),
    BasicAuth { username: String, password: String },
    BearerAuth { token: String },
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub enum ActionConfig {
    Block {
        block: bool,
    },
    Modify {
        modify: HashMap<String, HeaderValueConfig>,
    },
    Sign {
        aws_sigv4: String,
    },
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub enum HeaderValueConfig {
    Template(String),
    Vault(VaultHeaderConfig),
    AuthBasic {
        username: Box<HeaderValueConfig>,
        password: Box<HeaderValueConfig>,
    },
    AuthBearer {
        token: Box<HeaderValueConfig>,
    },
}

#[derive(Debug, Deserialize)]
pub struct VaultHeaderConfig {
    #[serde(flatten)]
    pub source: VaultReference,
    #[serde(default)]
    pub prefix: String,
    #[serde(default)]
    pub suffix: String,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            listen: "127.0.0.1:3000".into(),
            ca_cert: "ca.pem".into(),
            ca_key: "ca-key.pem".into(),
            upstream_ca: None,
            fallback: "block".into(),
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
                let dir = path
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .map(Path::to_path_buf)
                    .unwrap_or_else(|| PathBuf::from("."));
                Ok((Self::default(), dir))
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
        let vaults = Arc::new(VaultClients::new(
            &self.helpers.vault,
            config_dir,
            upstream_tls.clone(),
        )?);
        engine.vaults = Some(vaults.clone());

        for (name, ghc) in &self.helpers.github_apps {
            let key = match (&ghc.private_key, &ghc.private_key_file) {
                (Some(inline), _) => inline.clone(),
                (None, Some(file)) => {
                    let path = if file.is_absolute() {
                        file.clone()
                    } else {
                        config_dir.join(file)
                    };
                    ValueSource::Literal(std::fs::read_to_string(&path).map_err(|e| {
                        invalid(format!("github_app {name:?}: {}: {e}", path.display()))
                    })?)
                }
                (None, None) => {
                    return Err(invalid(format!(
                        "github_app {name:?}: needs private_key or private_key_file"
                    )))
                }
            };
            ghc.app_id.validate(&vaults)?;
            ghc.installation_id.validate(&vaults)?;
            key.validate(&vaults)?;
            let app = match (&ghc.app_id, &ghc.installation_id, &key) {
                (
                    ValueSource::Literal(app_id),
                    ValueSource::Literal(installation_id),
                    ValueSource::Literal(pem),
                ) => GithubApp::new(*app_id, *installation_id, pem, upstream_tls.clone())
                    .map_err(|e| invalid(format!("github_app {name:?}: {e}")))?,
                _ => GithubApp::new_dynamic(
                    ghc.app_id.clone(),
                    ghc.installation_id.clone(),
                    key,
                    vaults.clone(),
                    upstream_tls.clone(),
                ),
            };
            engine.github.insert(name.clone(), app);
        }
        for (name, awsc) in &self.helpers.aws_sigv4 {
            awsc.region.validate(&vaults)?;
            awsc.service.validate(&vaults)?;
            let credentials = match (&awsc.credentials, &awsc.access_key, &awsc.secret_key, &awsc.session_token) {
                (Some(location), None, None, None) => {
                    vaults.validate_location(location)?;
                    AwsCredentialsSource::Vault(location.clone())
                }
                (Some(_), _, _, _) => return Err(invalid(format!(
                    "aws_sigv4 {name:?}: credentials cannot be combined with access_key, secret_key, or session_token"
                ))),
                (None, Some(access_key), Some(secret_key), session_token) => {
                    access_key.validate(&vaults)?;
                    secret_key.validate(&vaults)?;
                    if let Some(token) = session_token { token.validate(&vaults)?; }
                    AwsCredentialsSource::Fields {
                        access_key: access_key.clone(),
                        secret_key: secret_key.clone(),
                        session_token: session_token.clone(),
                    }
                }
                _ => return Err(invalid(format!(
                    "aws_sigv4 {name:?}: needs access_key and secret_key, or credentials"
                ))),
            };
            engine.aws.insert(
                name.clone(),
                AwsSignerProvider::new(
                    credentials,
                    awsc.region.clone(),
                    awsc.service.clone(),
                    vaults.clone(),
                ),
            );
        }

        for (i, pc) in self.policies.iter().enumerate() {
            let modifies = !matches!(pc.action, ActionConfig::Block { .. });
            let host = pc.r#match.host.as_ref().map(|h| h.to_ascii_lowercase());
            if modifies && host.is_none() {
                return Err(invalid(format!(
                    "policy #{i}: modify and signing rules require an exact host"
                )));
            }
            if let Some(h) = &host {
                if h.ends_with('.') || rustls::pki_types::ServerName::try_from(h.clone()).is_err() {
                    return Err(invalid(format!("policy #{i}: invalid host {h:?}")));
                }
            }
            if pc.r#match.port == Some(0) {
                return Err(invalid(format!("policy #{i}: port must be nonzero")));
            }
            let methods = pc
                .r#match
                .methods
                .iter()
                .map(|m| {
                    http::Method::from_bytes(m.as_bytes())
                        .map_err(|e| invalid(format!("policy #{i}: invalid method {m:?}: {e}")))
                })
                .collect::<std::io::Result<Vec<_>>>()?;
            for path in &pc.r#match.paths {
                let parsed = path
                    .parse::<http::uri::PathAndQuery>()
                    .map_err(|e| invalid(format!("policy #{i}: invalid path {path:?}: {e}")))?;
                if !path.starts_with('/') || parsed.query().is_some() || parsed.path() != path {
                    return Err(invalid(format!(
                        "policy #{i}: path must be an absolute path without a query"
                    )));
                }
            }
            let matcher = Matcher {
                host,
                exact_host: modifies,
                port: pc.r#match.port.or(if modifies { Some(443) } else { None }),
                headers: pc
                    .r#match
                    .headers
                    .iter()
                    .map(|(k, v)| {
                        HeaderName::from_str(k)
                            .map(|n| {
                                (
                                    n,
                                    match v {
                                        MatchHeaderConfig::String(s) if s == "*" => {
                                            HeaderMatcher::Any
                                        }
                                        MatchHeaderConfig::String(s) => {
                                            HeaderMatcher::PefectMatch(s.clone())
                                        }
                                        MatchHeaderConfig::BasicAuth { username, password } => {
                                            HeaderMatcher::BasicAuth {
                                                username: username.clone(),
                                                password: password.clone(),
                                            }
                                        }
                                        MatchHeaderConfig::BearerAuth { token } => {
                                            HeaderMatcher::BearerAuth {
                                                token: token.clone(),
                                            }
                                        }
                                    },
                                )
                            })
                            .map_err(|e| invalid(format!("policy #{i} match header {k:?}: {e}")))
                    })
                    .collect::<std::io::Result<Vec<_>>>()?,
                methods,
                paths: pc.r#match.paths.clone(),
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
                            let name = HeaderName::from_str(k)
                                .map_err(|e| invalid(format!("policy #{i} header {k:?}: {e}")))?;
                            if matches!(
                                name.as_str(),
                                "host"
                                    | "content-length"
                                    | "connection"
                                    | "proxy-connection"
                                    | "proxy-authorization"
                                    | "proxy-authenticate"
                                    | "keep-alive"
                                    | "te"
                                    | "trailer"
                                    | "transfer-encoding"
                                    | "upgrade"
                            ) {
                                return Err(invalid(format!(
                                    "policy #{i}: cannot modify hop-by-hop or Host header {k:?}"
                                )));
                            }

                            let template = match v {
                                HeaderValueConfig::Template(value) => ValueTemplate::parse(value)
                                    .map_err(|e| {
                                    invalid(format!("policy #{i} header {k:?}: {e}"))
                                })?,
                                HeaderValueConfig::Vault(value) => {
                                    vaults.validate_reference(&value.source)?;
                                    ValueTemplate::VaultSecret {
                                        source: ValueSource::Vault(Box::new(value.source.clone())),
                                        prefix: value.prefix.clone(),
                                        suffix: value.suffix.clone(),
                                    }
                                }
                                HeaderValueConfig::AuthBasic { username, password } => {
                                    match (username.as_ref(), password.as_ref()) {
                                        (
                                            HeaderValueConfig::Template(u),
                                            HeaderValueConfig::Template(p),
                                        ) => {
                                            let uv = ValueTemplate::parse(u).map_err(|e| {
                                                invalid(format!("policy #{i} header {k:?}: {e}"))
                                            })?;
                                            let pv = ValueTemplate::parse(p).map_err(|e| {
                                                invalid(format!("policy #{i} header {k:?}: {e}"))
                                            })?;

                                            ValueTemplate::AuthBasic {
                                                username: Box::new(uv),
                                                password: Box::new(pv),
                                            }
                                        },
                                        _ => return Err(invalid(format!(
                                            "policy #{i} header {k:?}: AuthBasic requires both username and password to be templates"
                                        )))
                                    }
                                }
                                HeaderValueConfig::AuthBearer { token } => {
                                    match token.as_ref() {
                                            HeaderValueConfig::Template(u) => {
                                            let tv = ValueTemplate::parse(u).map_err(|e| {
                                                invalid(format!("policy #{i} header {k:?}: {e}"))
                                            })?;

                                            ValueTemplate::AuthBearer { token: Box::new(tv) }
                                        },
                                        _ => return Err(invalid(format!(
                                            "policy #{i} header {k:?}: AuthBasic requires both username and password to be templates"
                                        )))
                                    }
                                }
                            };
                            if let ValueTemplate::GithubToken { name, .. } = &template {
                                if !engine.github.contains_key(name) {
                                    return Err(invalid(format!(
                                        "policy #{i}: unknown github_app helper {name:?}"
                                    )));
                                }
                            }
                            Ok((name, template))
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

# No policy matches: block (default) or passthrough.
fallback: block

helpers:
  github_apps:
    # myapp:
    #   app_id: 123456
    #   installation_id: 9876543
    #   private_key_file: myapp.pem   # RSA PKCS#1 or PKCS#8; relative to this file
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
  #     headers: {}          # unconditional block, subject to earlier policies
  #   action:
  #     block: true
"#;
