//! Policy engine: match by host and header values, then block / modify / sign.

use std::collections::HashMap;
use std::sync::Arc;

use crate::aws_sigv4::AwsSignerProvider;
use crate::github_app::GithubApp;
use crate::vault::{ValueSource, VaultClients};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use bytes::Bytes;
use http::header::HeaderName;
use http::{HeaderValue, Method, Request, StatusCode};
use http_body_util::combinators::BoxBody;

pub type BoxedBody = BoxBody<Bytes, hyper::Error>;

#[derive(Debug)]
pub struct Matcher {
    /// Host suffix for block rules, exact host for modifying rules.
    pub host: Option<String>,
    pub exact_host: bool,
    pub port: Option<u16>,
    pub headers: Vec<(HeaderName, HeaderMatcher)>,
    pub methods: Vec<Method>,
    /// Exact, encoded paths; the query string is not matched.
    pub paths: Vec<String>,
}

#[derive(Debug)]
pub enum HeaderMatcher {
    Any,
    PefectMatch(String),
    BasicAuth { username: String, password: String },
    BearerAuth { token: String },
}

impl Matcher {
    fn matches_destination(&self, host: &str, port: u16) -> bool {
        if self.port.is_some_and(|p| p != port) {
            return false;
        }
        match &self.host {
            None => true,
            Some(expected) if host.eq_ignore_ascii_case(expected) => true,
            Some(expected) if !self.exact_host => host
                .strip_suffix(expected.as_str())
                .is_some_and(|prefix| prefix.ends_with('.')),
            Some(_) => false,
        }
    }

    fn is_conditional(&self) -> bool {
        !self.headers.is_empty() || !self.methods.is_empty() || !self.paths.is_empty()
    }

    fn matches(&self, host: &str, port: u16, req: &Request<BoxedBody>) -> bool {
        self.matches_destination(host, port)
            && (self.methods.is_empty() || self.methods.contains(req.method()))
            && (self.paths.is_empty() || self.paths.iter().any(|p| p == req.uri().path()))
            && self.headers.iter().all(|(name, expected)| {
                let values = req.headers().get_all(name);
                let mut values = values.iter();
                match (values.next(), values.next()) {
                    (Some(v), None) => match expected {
                        HeaderMatcher::Any => true,
                        HeaderMatcher::PefectMatch(e) => v.to_str().is_ok_and(|s| s == e),
                        HeaderMatcher::BasicAuth { username, password } => {
                            let Some(encoded) = v
                                .to_str()
                                .unwrap_or_default()
                                .strip_prefix("Basic ")
                                .or_else(|| v.to_str().unwrap().strip_prefix("basic "))
                            else {
                                return false;
                            };

                            let decoded = STANDARD.decode(encoded.trim()).unwrap_or_default();
                            let credentials = String::from_utf8(decoded).unwrap_or_default();

                            let Some((u, p)) = credentials.split_once(':') else {
                                return false; // Malformed credentials
                            };

                            username == u && password == p
                        }
                        HeaderMatcher::BearerAuth { token } => {
                            let Some((scheme, t)) = v
                                .to_str()
                                .unwrap_or_default()
                                .split_once(char::is_whitespace)
                            else {
                                return false;
                            };

                            if !scheme.eq_ignore_ascii_case("Bearer") {
                                return false;
                            }

                            let t = t.trim();
                            if t.is_empty() {
                                return false;
                            }

                            t == token
                        }
                    },
                    _ => false,
                }
            })
    }
}

#[derive(Debug)]
pub enum ValueTemplate {
    Literal(HeaderValue),
    /// `${github_app:NAME}` embedded in literal prefix/suffix.
    GithubToken {
        name: String,
        prefix: String,
        suffix: String,
    },
    VaultSecret {
        source: ValueSource<String>,
        prefix: String,
        suffix: String,
    },
    AuthBasic {
        username: Box<ValueTemplate>,
        password: Box<ValueTemplate>,
    },
    AuthBearer {
        token: Box<ValueTemplate>,
    },
}

impl ValueTemplate {
    const GITHUB_MARKER: &'static str = "${github_app:";

    pub fn parse(s: &str) -> Result<Self, String> {
        match s.find(Self::GITHUB_MARKER) {
            None => HeaderValue::from_str(s)
                .map(Self::Literal)
                .map_err(|e| e.to_string()),
            Some(start) => {
                let rest = &s[start + Self::GITHUB_MARKER.len()..];
                let end = rest.find('}').ok_or("unclosed ${github_app:...}")?;
                if rest[end + 1..].contains(Self::GITHUB_MARKER) {
                    return Err("at most one template per value".into());
                }
                Ok(Self::GithubToken {
                    name: rest[..end].to_string(),
                    prefix: s[..start].to_string(),
                    suffix: rest[end + 1..].to_string(),
                })
            }
        }
    }
}

#[derive(Debug)]
pub enum Action {
    Block,
    Modify(Vec<(HeaderName, ValueTemplate)>),
    AwsSigV4(String),
}

#[derive(Debug)]
pub struct Policy {
    pub matcher: Matcher,
    pub action: Action,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Fallback {
    PassThrough,
    #[default]
    Block,
}

#[derive(Default)]
pub struct Engine {
    pub policies: Vec<Policy>,
    pub fallback: Fallback,
    pub github: HashMap<String, GithubApp>,
    pub aws: HashMap<String, AwsSignerProvider>,
    pub vaults: Option<Arc<VaultClients>>,
}

impl Engine {
    /// Defer request-conditional decisions until after TLS interception.
    pub fn blocks_connect(&self, host: &str, port: u16) -> bool {
        match self
            .policies
            .iter()
            .find(|p| p.matcher.matches_destination(host, port))
        {
            Some(p) if p.matcher.is_conditional() => false,
            Some(p) => matches!(p.action, Action::Block),
            None => matches!(self.fallback, Fallback::Block),
        }
    }

    /// Apply the first matching policy to a request. `Err(status)` = respond
    /// with that status instead of forwarding.
    pub async fn process(
        &self,
        req: &mut Request<BoxedBody>,
        host: &str,
        port: u16,
        tls: bool,
    ) -> Result<(), StatusCode> {
        let action = match self
            .policies
            .iter()
            .find(|p| p.matcher.matches(host, port, req))
        {
            Some(p) => &p.action,
            None => {
                return match self.fallback {
                    Fallback::PassThrough => Ok(()),
                    Fallback::Block => Err(StatusCode::FORBIDDEN),
                }
            }
        };
        // Modify rules can contain literal secrets, not just helper templates.
        if !tls && !matches!(action, Action::Block) {
            return Err(StatusCode::FORBIDDEN);
        }
        match action {
            Action::Block => {
                tracing::info!(%host, "blocked by policy");
                Err(StatusCode::FORBIDDEN)
            }
            Action::Modify(templates) => {
                for (name, tmpl) in templates {
                    async fn run_tmpl(
                        engine: &Engine,
                        tmpl: &ValueTemplate,
                    ) -> Result<HeaderValue, StatusCode> {
                        match tmpl {
                            ValueTemplate::Literal(v) => Ok(v.clone()),
                            ValueTemplate::GithubToken {
                                name: app,
                                prefix,
                                suffix,
                            } => {
                                let gh = engine.github.get(app).ok_or_else(|| {
                                    tracing::error!(%app, "unknown github_app helper");
                                    StatusCode::INTERNAL_SERVER_ERROR
                                })?;
                                let token = gh.token().await.map_err(|e| {
                                    tracing::error!(%app, error = %e, "github token fetch failed");
                                    StatusCode::BAD_GATEWAY
                                })?;
                                HeaderValue::from_str(&format!("{prefix}{token}{suffix}"))
                                    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
                            }
                            ValueTemplate::VaultSecret {
                                source,
                                prefix,
                                suffix,
                            } => {
                                let vaults = engine
                                    .vaults
                                    .as_ref()
                                    .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;
                                let secret = source.resolve_checked(vaults).await.map_err(|e| {
                                    tracing::error!(error = %e, "Vault header secret fetch failed");
                                    StatusCode::BAD_GATEWAY
                                })?;
                                if !secret.validity.valid() {
                                    return Err(StatusCode::BAD_GATEWAY);
                                }
                                HeaderValue::from_str(&format!("{prefix}{}{suffix}", secret.value))
                                    .map_err(|_| StatusCode::BAD_GATEWAY)
                            }
                            ValueTemplate::AuthBasic { username, password } => {
                                let u = Box::pin(run_tmpl(engine, username)).await?;
                                let p = Box::pin(run_tmpl(engine, password)).await?;
                                let credentials = format!(
                                    "{}:{}",
                                    u.to_str().unwrap_or(""),
                                    p.to_str().unwrap_or("")
                                );
                                let encoded = STANDARD.encode(credentials);
                                Ok(HeaderValue::from_str(&format!("Basic {encoded}"))
                                    .expect("valid base64 is valid header value"))
                            }
                            ValueTemplate::AuthBearer { token } => {
                                let t = Box::pin(run_tmpl(engine, token)).await?;

                                Ok(HeaderValue::from_str(&format!(
                                    "Bearer {}",
                                    t.to_str().expect("valid header value")
                                ))
                                .expect("valid header value"))
                            }
                        }
                    }
                    let value = run_tmpl(self, tmpl).await?;
                    req.headers_mut().insert(name.clone(), value);
                    tracing::info!(%host, header = %name, "header modified by policy");
                }
                Ok(())
            }
            Action::AwsSigV4(name) => {
                let signer = self.aws.get(name).ok_or_else(|| {
                    tracing::error!(%name, "unknown aws_sigv4 helper");
                    StatusCode::INTERNAL_SERVER_ERROR
                })?;
                signer.sign(req).await.map_err(|e| {
                    tracing::error!(%name, error = %e, "sigv4 signing failed");
                    StatusCode::BAD_GATEWAY
                })?;
                tracing::info!(%host, signer = %name, "request signed (sigv4)");
                Ok(())
            }
        }
    }
}
