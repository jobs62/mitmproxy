//! Policy engine: match by host and header values, then block / modify / sign.

use std::collections::HashMap;
use std::sync::Arc;

use bytes::Bytes;
use http::header::HeaderName;
use http::{HeaderMap, HeaderValue, Request, StatusCode};
use http_body_util::combinators::BoxBody;

use crate::aws_sigv4::AwsSignerProvider;
use crate::github_app::GithubApp;
use crate::vault::{ValueSource, VaultClients};

pub type BoxedBody = BoxBody<Bytes, hyper::Error>;

#[derive(Debug)]
pub struct Matcher {
    /// Host suffix; `None` matches any host.
    pub host: Option<String>,
    /// Exact header values; `"*"` = header must be present.
    pub headers: Vec<(HeaderName, String)>,
}

impl Matcher {
    fn host_matches(suffix: &str, host: &str) -> bool {
        host == suffix || host.ends_with(&format!(".{suffix}"))
    }

    pub fn matches(&self, host: &str, headers: &HeaderMap) -> bool {
        if let Some(h) = &self.host {
            if !Self::host_matches(h, host) {
                return false;
            }
        }
        self.headers
            .iter()
            .all(|(name, expected)| match headers.get(name) {
                Some(v) => expected == "*" || v.to_str().is_ok_and(|s| s == expected),
                None => false,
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
    #[default]
    PassThrough,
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
    /// CONNECT-time decision. Only a header-less match can be decided here;
    /// header-conditional policies are evaluated per decrypted request.
    pub fn blocks_connect(&self, host: &str) -> bool {
        let empty = HeaderMap::new();
        match self
            .policies
            .iter()
            .find(|p| p.matcher.matches(host, &empty))
        {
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
    ) -> Result<(), StatusCode> {
        let action = match self
            .policies
            .iter()
            .find(|p| p.matcher.matches(host, req.headers()))
        {
            Some(p) => &p.action,
            None => {
                return match self.fallback {
                    Fallback::PassThrough => Ok(()),
                    Fallback::Block => Err(StatusCode::FORBIDDEN),
                }
            }
        };
        match action {
            Action::Block => {
                tracing::info!(%host, "blocked by policy");
                Err(StatusCode::FORBIDDEN)
            }
            Action::Modify(templates) => {
                for (name, tmpl) in templates {
                    let value = match tmpl {
                        ValueTemplate::Literal(v) => v.clone(),
                        ValueTemplate::GithubToken {
                            name: app,
                            prefix,
                            suffix,
                        } => {
                            let gh = self.github.get(app).ok_or_else(|| {
                                tracing::error!(%app, "unknown github_app helper");
                                StatusCode::INTERNAL_SERVER_ERROR
                            })?;
                            let token = gh.token().await.map_err(|e| {
                                tracing::error!(%app, error = %e, "github token fetch failed");
                                StatusCode::BAD_GATEWAY
                            })?;
                            HeaderValue::from_str(&format!("{prefix}{token}{suffix}"))
                                .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
                        }
                        ValueTemplate::VaultSecret {
                            source,
                            prefix,
                            suffix,
                        } => {
                            let vaults = self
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
                                .map_err(|_| StatusCode::BAD_GATEWAY)?
                        }
                    };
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
