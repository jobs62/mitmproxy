//! Vault/OpenBao secret sources. Responses and tokens must never appear in errors.

use std::collections::HashMap;
use std::io::{self, Read};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use http::{header, HeaderValue, Request, StatusCode, Uri};
use http_body_util::{BodyExt, Empty};
use hyper_util::rt::TokioIo;
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::{Map, Value};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use tokio::net::TcpStream;
use tokio::sync::{watch, Mutex as AsyncMutex};
use tokio_rustls::TlsConnector;

const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
const MAX_TOKEN_BYTES: usize = 16 * 1024;
const MAX_CACHE_ENTRIES: usize = 64;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

type SecretData = Arc<Map<String, Value>>;
type FlightResult = Result<Arc<Secret>, String>;

fn default_ttl() -> u64 {
    60
}

#[derive(Debug, Deserialize)]
pub struct VaultConfig {
    pub address: String,
    pub token_file: PathBuf,
    #[serde(default = "default_ttl")]
    pub cache_ttl_seconds: u64,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Hash, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum VaultEngine {
    #[default]
    Kv2,
    Generic,
}

#[derive(Clone, Debug, Deserialize)]
pub struct VaultLocation {
    pub vault: String,
    pub mount: String,
    pub path: String,
    #[serde(default)]
    pub engine: VaultEngine,
}

#[derive(Clone, Debug, Deserialize)]
pub struct VaultReference {
    pub vault: String,
    pub mount: String,
    pub path: String,
    pub key: String,
    #[serde(default)]
    pub engine: VaultEngine,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
pub enum ValueSource<T> {
    Literal(T),
    Vault(Box<VaultReference>),
}

pub struct SecretValidity(Option<Arc<Secret>>);

impl SecretValidity {
    pub fn valid(&self) -> bool {
        self.0.as_ref().is_none_or(|secret| secret.valid())
    }
}

pub struct Resolved<T> {
    pub value: T,
    pub validity: SecretValidity,
}

impl VaultReference {
    fn location(&self) -> VaultLocation {
        VaultLocation {
            vault: self.vault.clone(),
            mount: self.mount.clone(),
            path: self.path.clone(),
            engine: self.engine,
        }
    }
}

impl<T: Clone + DeserializeOwned> ValueSource<T> {
    pub fn validate(&self, clients: &VaultClients) -> io::Result<()> {
        match self {
            Self::Literal(_) => Ok(()),
            Self::Vault(reference) => clients.validate_reference(reference),
        }
    }

    #[cfg(test)]
    pub async fn resolve(&self, clients: &VaultClients) -> Result<T, String> {
        Ok(self.resolve_checked(clients).await?.value)
    }

    pub async fn resolve_checked(&self, clients: &VaultClients) -> Result<Resolved<T>, String> {
        match self {
            Self::Literal(value) => Ok(Resolved {
                value: value.clone(),
                validity: SecretValidity(None),
            }),
            Self::Vault(reference) => {
                clients
                    .validate_reference(reference)
                    .map_err(|_| "invalid Vault reference".to_string())?;
                let data = clients.get_checked(&reference.location()).await?;
                let value = data
                    .value
                    .get(&reference.key)
                    .ok_or("Vault response is missing the requested key")?;
                Ok(Resolved {
                    value: serde_json::from_value(value.clone())
                        .map_err(|_| "Vault response value has the wrong type".to_string())?,
                    validity: data.validity,
                })
            }
        }
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

// URL path segments are deliberately not percent-decoded or interpreted by the server.
fn valid_path(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= 4096
        && path.split('/').all(|segment| {
            !segment.is_empty()
                && segment != "."
                && segment != ".."
                && segment
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~'))
        })
}

fn valid_name(name: &str) -> bool {
    name.len() <= 256 && !name.contains('/') && valid_path(name)
}

#[derive(Clone)]
struct Endpoint {
    host: String,
    connect_host: String,
    port: u16,
    authority: String,
    prefix: String,
    https: bool,
    token_file: PathBuf,
    ttl: Duration,
    tls: Arc<rustls::ClientConfig>,
}

impl Endpoint {
    fn new(config: &VaultConfig, dir: &Path, tls: Arc<rustls::ClientConfig>) -> io::Result<Self> {
        if config.address.contains('#') || config.address.contains('\\') {
            return Err(invalid("invalid Vault address"));
        }
        let uri: Uri = config
            .address
            .parse()
            .map_err(|_| invalid("invalid Vault address"))?;
        let https = match uri.scheme_str() {
            Some("https") => true,
            Some("http") => false,
            _ => return Err(invalid("Vault address must use HTTPS or loopback HTTP")),
        };
        let authority = uri
            .authority()
            .ok_or_else(|| invalid("invalid Vault address"))?;
        let raw_authority = authority.as_str();
        if raw_authority.contains('@') || raw_authority.contains('%') || uri.query().is_some() {
            return Err(invalid("invalid Vault address"));
        }
        let host = uri
            .host()
            .ok_or_else(|| invalid("invalid Vault address"))?
            .trim_matches(['[', ']']);
        if host.is_empty() {
            return Err(invalid("invalid Vault address"));
        }
        let suffix = if raw_authority.starts_with('[') {
            let end = raw_authority
                .find(']')
                .ok_or_else(|| invalid("invalid Vault address"))?;
            &raw_authority[end + 1..]
        } else {
            &raw_authority[host.len()..]
        };
        let port = if suffix.is_empty() {
            if https {
                443
            } else {
                80
            }
        } else {
            let digits = suffix
                .strip_prefix(':')
                .ok_or_else(|| invalid("invalid Vault port"))?;
            if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
                return Err(invalid("invalid Vault port"));
            }
            let port: u16 = digits.parse().map_err(|_| invalid("invalid Vault port"))?;
            if port == 0 {
                return Err(invalid("invalid Vault port"));
            }
            port
        };
        let ip = host.parse::<IpAddr>().ok();
        if ip.is_none()
            && !host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'))
        {
            return Err(invalid("invalid Vault host"));
        }
        if https {
            rustls::pki_types::ServerName::try_from(host.to_owned())
                .map_err(|_| invalid("invalid Vault host"))?;
        } else if !ip.is_some_and(|ip| ip.is_loopback()) && !host.eq_ignore_ascii_case("localhost")
        {
            return Err(invalid("HTTP Vault address must be loopback"));
        }
        let prefix = uri.path().trim_end_matches('/');
        if !prefix.is_empty() && (!prefix.starts_with('/') || !valid_path(&prefix[1..])) {
            return Err(invalid("invalid Vault address path"));
        }
        let token_file = if config.token_file.is_absolute() {
            config.token_file.clone()
        } else {
            dir.join(&config.token_file)
        };
        let mut bytes = Vec::new();
        std::fs::File::open(&token_file)
            .map_err(|_| invalid("cannot read Vault token file"))?
            .take((MAX_TOKEN_BYTES + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|_| invalid("cannot read Vault token file"))?;
        token_header(&bytes).map_err(|_| invalid("invalid Vault token file"))?;
        Ok(Self {
            host: host.to_owned(),
            // Do not let name resolution turn an allowed plaintext localhost into a remote host.
            connect_host: if !https && host.eq_ignore_ascii_case("localhost") {
                "127.0.0.1".to_string()
            } else {
                host.to_owned()
            },
            port,
            authority: raw_authority.to_owned(),
            prefix: prefix.to_owned(),
            https,
            token_file,
            ttl: Duration::from_secs(config.cache_ttl_seconds),
            tls,
        })
    }

    async fn fetch(&self, location: &VaultLocation) -> FlightResult {
        let started = Instant::now();
        let wall_started = OffsetDateTime::now_utc();
        let result = tokio::time::timeout(REQUEST_TIMEOUT, self.fetch_inner(location))
            .await
            .map_err(|_| "Vault request timed out".to_string())??;
        let secret = Secret::from_response(result, location.engine, started, wall_started)?;
        if !secret.valid() {
            return Err("Vault credentials have expired or are too close to expiry".into());
        }
        Ok(secret)
    }

    async fn fetch_inner(&self, location: &VaultLocation) -> Result<Value, String> {
        let mut token = Vec::new();
        tokio::fs::File::open(&self.token_file)
            .await
            .map_err(|_| "cannot read Vault token file".to_string())?
            .take((MAX_TOKEN_BYTES + 1) as u64)
            .read_to_end(&mut token)
            .await
            .map_err(|_| "cannot read Vault token file".to_string())?;
        let token = token_header(&token)?;
        let path = match location.engine {
            VaultEngine::Kv2 => format!(
                "{}/v1/{}/data/{}",
                self.prefix, location.mount, location.path
            ),
            VaultEngine::Generic => {
                format!("{}/v1/{}/{}", self.prefix, location.mount, location.path)
            }
        };
        let request = Request::get(path)
            .header(header::HOST, self.authority.as_str())
            .header(header::CONNECTION, "close")
            .header("x-vault-token", token)
            .body(Empty::<Bytes>::new())
            .map_err(|_| "invalid Vault request".to_string())?;
        let stream = TcpStream::connect((self.connect_host.as_str(), self.port))
            .await
            .map_err(|_| "Vault connection failed".to_string())?;
        if self.https {
            let name = rustls::pki_types::ServerName::try_from(self.host.clone())
                .map_err(|_| "invalid Vault host".to_string())?;
            let stream = TlsConnector::from(self.tls.clone())
                .connect(name, stream)
                .await
                .map_err(|_| "Vault TLS connection failed".to_string())?;
            exchange(stream, request).await
        } else {
            exchange(stream, request).await
        }
    }
}

fn token_header(bytes: &[u8]) -> Result<HeaderValue, String> {
    if bytes.len() > MAX_TOKEN_BYTES {
        return Err("invalid Vault token file".into());
    }
    let bytes = bytes
        .strip_suffix(b"\r\n")
        .or_else(|| bytes.strip_suffix(b"\n"))
        .or_else(|| bytes.strip_suffix(b"\r"))
        .unwrap_or(bytes);
    if bytes.is_empty() {
        return Err("invalid Vault token file".into());
    }
    let mut value =
        HeaderValue::from_bytes(bytes).map_err(|_| "invalid Vault token file".to_string())?;
    value.set_sensitive(true);
    Ok(value)
}

struct ConnectionTask(tokio::task::JoinHandle<()>);
impl Drop for ConnectionTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

async fn exchange<S>(stream: S, request: Request<Empty<Bytes>>) -> Result<Value, String>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|_| "Vault HTTP handshake failed".to_string())?;
    let _task = ConnectionTask(tokio::spawn(async move {
        let _ = connection.await;
    }));
    let response = sender
        .send_request(request)
        .await
        .map_err(|_| "Vault request failed".to_string())?;
    if response.status() != StatusCode::OK {
        return Err(format!(
            "Vault request failed with HTTP {}",
            response.status().as_u16()
        ));
    }
    if response
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok())
        .is_some_and(|n| n > MAX_RESPONSE_BYTES as u64)
    {
        return Err("Vault response exceeds size limit".into());
    }
    let mut body = response.into_body();
    let mut bytes = BytesMut::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|_| "Vault response failed".to_string())?;
        if let Some(data) = frame.data_ref() {
            if data.len() > MAX_RESPONSE_BYTES - bytes.len() {
                return Err("Vault response exceeds size limit".into());
            }
            bytes.extend_from_slice(data);
        }
    }
    serde_json::from_slice(&bytes).map_err(|_| "invalid Vault response".to_string())
}

struct Secret {
    data: SecretData,
    started: Instant,
    safe_lifetime: Option<Duration>,
    expiration: Option<OffsetDateTime>,
}

impl Secret {
    fn from_response(
        response: Value,
        engine: VaultEngine,
        started: Instant,
        wall_started: OffsetDateTime,
    ) -> FlightResult {
        let envelope = response.as_object().ok_or("invalid Vault response")?;
        let lease = match envelope.get("lease_duration") {
            None => None,
            Some(value) => {
                let seconds = value.as_u64().ok_or("invalid Vault lease duration")?;
                (seconds > 0).then_some(Duration::from_secs(seconds))
            }
        };
        let data = envelope
            .get("data")
            .and_then(Value::as_object)
            .ok_or("invalid Vault response")?;
        let data = match engine {
            VaultEngine::Kv2 => data
                .get("data")
                .and_then(Value::as_object)
                .ok_or("invalid Vault response")?,
            VaultEngine::Generic => data,
        };
        let mut expiration = None;
        let mut lifetime = lease;
        for field in ["expiration", "expires_at"] {
            if let Some(value) = data.get(field) {
                let text = value
                    .as_str()
                    .ok_or("invalid Vault credential expiration")?;
                let timestamp = OffsetDateTime::parse(text, &Rfc3339)
                    .map_err(|_| "invalid Vault credential expiration")?;
                let remaining = Duration::try_from(timestamp - wall_started)
                    .map_err(|_| "Vault credentials have expired")?;
                if remaining.is_zero() {
                    return Err("Vault credentials have expired".into());
                }
                lifetime = Some(lifetime.map_or(remaining, |old| old.min(remaining)));
                expiration =
                    Some(expiration.map_or(timestamp, |old: OffsetDateTime| old.min(timestamp)));
            }
        }
        let safe_lifetime = lifetime
            .map(|duration| duration.saturating_sub((duration / 10).min(Duration::from_secs(5))));
        Ok(Arc::new(Self {
            data: Arc::new(data.clone()),
            started,
            safe_lifetime,
            expiration,
        }))
    }

    fn valid(&self) -> bool {
        self.safe_lifetime
            .is_none_or(|duration| self.started.elapsed() < duration)
            && self
                .expiration
                .is_none_or(|expiration| OffsetDateTime::now_utc() < expiration)
    }
}

#[derive(Hash, PartialEq, Eq, Clone)]
struct CacheKey {
    vault: String,
    mount: String,
    path: String,
    engine: VaultEngine,
}

#[derive(Default)]
struct CacheState {
    cached: Option<Arc<Secret>>,
    flight: Option<watch::Sender<Option<FlightResult>>>,
}

struct CacheEntry {
    state: Arc<AsyncMutex<CacheState>>,
    used: Instant,
}

pub struct VaultClients {
    endpoints: HashMap<String, Endpoint>,
    cache: Mutex<HashMap<CacheKey, CacheEntry>>,
}

impl VaultClients {
    pub fn new(
        configs: &HashMap<String, VaultConfig>,
        config_dir: &Path,
        tls: Arc<rustls::ClientConfig>,
    ) -> io::Result<Self> {
        // The transport below speaks HTTP/1.1, regardless of the caller's ALPN preferences.
        let mut http1_tls = (*tls).clone();
        http1_tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        let tls = Arc::new(http1_tls);
        let mut endpoints = HashMap::with_capacity(configs.len());
        for (name, config) in configs {
            if !valid_name(name) {
                return Err(invalid("invalid Vault helper name"));
            }
            endpoints.insert(
                name.clone(),
                Endpoint::new(config, config_dir, tls.clone())?,
            );
        }
        Ok(Self {
            endpoints,
            cache: Mutex::new(HashMap::new()),
        })
    }

    pub fn validate_location(&self, location: &VaultLocation) -> io::Result<()> {
        if !valid_name(&location.vault) || !self.endpoints.contains_key(&location.vault) {
            return Err(invalid("unknown or invalid Vault helper name"));
        }
        if !valid_path(&location.mount) || !valid_path(&location.path) {
            return Err(invalid("invalid Vault mount or path"));
        }
        Ok(())
    }

    pub fn validate_reference(&self, reference: &VaultReference) -> io::Result<()> {
        self.validate_location(&reference.location())?;
        if reference.key.is_empty() || reference.key.len() > 4096 {
            return Err(invalid("invalid Vault key"));
        }
        Ok(())
    }

    #[cfg(test)]
    pub async fn get(&self, location: &VaultLocation) -> Result<SecretData, String> {
        Ok(self.get_checked(location).await?.value)
    }

    pub async fn get_checked(
        &self,
        location: &VaultLocation,
    ) -> Result<Resolved<SecretData>, String> {
        self.validate_location(location)
            .map_err(|_| "invalid Vault location".to_string())?;
        let endpoint = self
            .endpoints
            .get(&location.vault)
            .ok_or("unknown Vault helper")?
            .clone();
        let key = CacheKey {
            vault: location.vault.clone(),
            mount: location.mount.clone(),
            path: location.path.clone(),
            engine: location.engine,
        };
        let state = {
            let mut cache = self
                .cache
                .lock()
                .map_err(|_| "Vault cache unavailable".to_string())?;
            if !cache.contains_key(&key) {
                if cache.len() >= MAX_CACHE_ENTRIES {
                    let victim = cache
                        .iter()
                        .filter(|(_, entry)| Arc::strong_count(&entry.state) == 1)
                        .min_by_key(|(_, entry)| entry.used)
                        .map(|(key, _)| key.clone());
                    match victim {
                        Some(victim) => {
                            cache.remove(&victim);
                        }
                        None => return Err("Vault cache capacity exceeded".into()),
                    }
                }
                cache.insert(
                    key.clone(),
                    CacheEntry {
                        state: Arc::new(AsyncMutex::new(CacheState::default())),
                        used: Instant::now(),
                    },
                );
            }
            let entry = cache.get_mut(&key).ok_or("Vault cache unavailable")?;
            entry.used = Instant::now();
            entry.state.clone()
        };
        let mut state_guard = state.lock().await;
        if let Some(secret) = &state_guard.cached {
            if secret.valid() && secret.started.elapsed() < endpoint.ttl {
                return Ok(Resolved {
                    value: secret.data.clone(),
                    validity: SecretValidity(Some(secret.clone())),
                });
            }
        }
        state_guard.cached = None;
        let mut receiver = if let Some(flight) = &state_guard.flight {
            flight.subscribe()
        } else {
            let (sender, receiver) = watch::channel(None);
            state_guard.flight = Some(sender.clone());
            let state = state.clone();
            let location = location.clone();
            tokio::spawn(async move {
                let result = endpoint.fetch(&location).await;
                let mut guard = state.lock().await;
                if !endpoint.ttl.is_zero() {
                    if let Ok(secret) = &result {
                        if secret.valid() && secret.started.elapsed() < endpoint.ttl {
                            guard.cached = Some(secret.clone());
                        }
                    }
                }
                guard.flight = None;
                let _ = sender.send(Some(result));
            });
            receiver
        };
        drop(state_guard);
        loop {
            if let Some(result) = receiver.borrow().clone() {
                let secret = result?;
                if !secret.valid() {
                    return Err("Vault credentials have expired or are too close to expiry".into());
                }
                return Ok(Resolved {
                    value: secret.data.clone(),
                    validity: SecretValidity(Some(secret)),
                });
            }
            receiver
                .changed()
                .await
                .map_err(|_| "Vault refresh failed".to_string())?;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    use http::Response;
    use http_body_util::Full;
    use hyper::service::service_fn;
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

    struct TestDir(PathBuf);

    impl TestDir {
        fn new() -> Self {
            let dir = std::env::temp_dir().join(format!(
                "mitmproxy-vault-{}-{}",
                std::process::id(),
                NEXT_DIR.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir(&dir).unwrap();
            std::fs::write(dir.join("token"), "first-token\r\n").unwrap();
            Self(dir)
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn tls_with_roots(roots: rustls::RootCertStore) -> Arc<rustls::ClientConfig> {
        Arc::new(
            rustls::ClientConfig::builder_with_provider(
                rustls::crypto::aws_lc_rs::default_provider().into(),
            )
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth(),
        )
    }

    fn tls() -> Arc<rustls::ClientConfig> {
        tls_with_roots(rustls::RootCertStore::empty())
    }

    fn config(address: String, ttl: u64) -> VaultConfig {
        VaultConfig {
            address,
            token_file: "token".into(),
            cache_ttl_seconds: ttl,
        }
    }

    fn clients(dir: &TestDir, address: String, ttl: u64) -> Arc<VaultClients> {
        Arc::new(
            VaultClients::new(
                &HashMap::from([("test".into(), config(address, ttl))]),
                &dir.0,
                tls(),
            )
            .unwrap(),
        )
    }

    fn location(engine: VaultEngine) -> VaultLocation {
        VaultLocation {
            vault: "test".into(),
            mount: "secret/team".into(),
            path: "github/ci".into(),
            engine,
        }
    }

    struct MockState {
        body: String,
        status: StatusCode,
        requests: Vec<(String, String)>,
        delay: Duration,
    }

    struct Mock {
        address: String,
        state: Arc<Mutex<MockState>>,
        task: tokio::task::JoinHandle<()>,
    }

    impl Mock {
        async fn start(body: &str, tls: Option<TlsAcceptor>) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = format!(
                "{}://{}",
                if tls.is_some() { "https" } else { "http" },
                listener.local_addr().unwrap()
            );
            let state = Arc::new(Mutex::new(MockState {
                body: body.into(),
                status: StatusCode::OK,
                requests: Vec::new(),
                delay: Duration::ZERO,
            }));
            let server_state = state.clone();
            let task = tokio::spawn(async move {
                loop {
                    let (stream, _) = match listener.accept().await {
                        Ok(value) => value,
                        Err(_) => break,
                    };
                    let state = server_state.clone();
                    let tls = tls.clone();
                    tokio::spawn(async move {
                        if let Some(tls) = tls {
                            if let Ok(stream) = tls.accept(stream).await {
                                serve(stream, state).await;
                            }
                        } else {
                            serve(stream, state).await;
                        }
                    });
                }
            });
            Self {
                address,
                state,
                task,
            }
        }

        fn respond(&self, status: StatusCode, body: &str) {
            let mut state = self.state.lock().unwrap();
            state.status = status;
            state.body = body.into();
        }
    }

    impl Drop for Mock {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    async fn serve<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        stream: S,
        state: Arc<Mutex<MockState>>,
    ) {
        let service = service_fn(move |request: Request<hyper::body::Incoming>| {
            let state = state.clone();
            async move {
                let (status, body, delay) = {
                    let mut state = state.lock().unwrap();
                    let token = request
                        .headers()
                        .get("x-vault-token")
                        .unwrap()
                        .to_str()
                        .unwrap()
                        .to_owned();
                    state.requests.push((request.uri().to_string(), token));
                    (state.status, state.body.clone(), state.delay)
                };
                tokio::time::sleep(delay).await;
                Ok::<_, std::convert::Infallible>(
                    Response::builder()
                        .status(status)
                        .body(Full::new(Bytes::from(body)))
                        .unwrap(),
                )
            }
        });
        let _ = hyper::server::conn::http1::Builder::new()
            .serve_connection(TokioIo::new(stream), service)
            .await;
    }

    #[test]
    fn validates_addresses_paths_and_reference_names() {
        let dir = TestDir::new();
        for address in [
            "http://example.com",
            "http://127.0.0.1:0",
            "http://127.0.0.1:abc",
            "https://user@host",
            "https://host?query=1",
            "https://host/../admin",
            "https://host/%2e%2e",
            "https://host/#fragment",
            "https://host\\evil",
        ] {
            let configs = HashMap::from([("test".into(), config(address.into(), 60))]);
            assert!(
                VaultClients::new(&configs, &dir.0, tls()).is_err(),
                "{address}"
            );
        }
        let clients = clients(&dir, "https://vault.example:8200/base".into(), 60);
        for bad in [
            "",
            "/leading",
            "trailing/",
            "a//b",
            "a/../b",
            "a/%2e%2e/b",
            "a?x",
            "a#x",
        ] {
            let mut loc = location(VaultEngine::Kv2);
            loc.path = bad.into();
            assert!(clients.validate_location(&loc).is_err(), "{bad}");
            loc.path = "safe".into();
            loc.mount = bad.into();
            assert!(clients.validate_location(&loc).is_err(), "{bad}");
        }
        let mut loc = location(VaultEngine::Kv2);
        loc.vault = "missing".into();
        assert!(clients.validate_location(&loc).is_err());
        let bad_name =
            HashMap::from([("../bad".into(), config("https://vault.example".into(), 60))]);
        assert!(VaultClients::new(&bad_name, &dir.0, tls()).is_err());
        let decoded: VaultConfig =
            serde_yaml::from_str("address: https://vault.example\ntoken_file: token\n").unwrap();
        assert_eq!(decoded.cache_ttl_seconds, 60);
        let reference: VaultReference =
            serde_yaml::from_str("vault: test\nmount: secret\npath: p\nkey: k\n").unwrap();
        assert_eq!(reference.engine, VaultEngine::Kv2);
    }

    #[tokio::test]
    async fn caches_single_flight_refreshes_and_reloads_token() {
        let mock = Mock::start(r#"{"data":{"data":{"key":"first"}}}"#, None).await;
        mock.state.lock().unwrap().delay = Duration::from_millis(50);
        let dir = TestDir::new();
        let clients = clients(&dir, format!("{}/prefix", mock.address), 1);
        let mut tasks = tokio::task::JoinSet::new();
        for _ in 0..16 {
            let clients = clients.clone();
            tasks.spawn(async move { clients.get(&location(VaultEngine::Kv2)).await.unwrap() });
        }
        while let Some(result) = tasks.join_next().await {
            assert_eq!(result.unwrap()["key"], "first");
        }
        assert_eq!(mock.state.lock().unwrap().requests.len(), 1);
        mock.respond(StatusCode::OK, r#"{"data":{"data":{"key":"second"}}}"#);
        std::fs::write(dir.0.join("token"), "second-token\n").unwrap();
        assert_eq!(
            clients.get(&location(VaultEngine::Kv2)).await.unwrap()["key"],
            "first"
        );
        tokio::time::sleep(Duration::from_millis(1050)).await;
        assert_eq!(
            clients.get(&location(VaultEngine::Kv2)).await.unwrap()["key"],
            "second"
        );
        let state = mock.state.lock().unwrap();
        assert_eq!(
            state.requests,
            vec![
                (
                    "/prefix/v1/secret/team/data/github/ci".into(),
                    "first-token".into()
                ),
                (
                    "/prefix/v1/secret/team/data/github/ci".into(),
                    "second-token".into()
                ),
            ]
        );
    }

    #[tokio::test]
    async fn zero_ttl_resolves_typed_values_without_interpreting_secrets() {
        let mock = Mock::start(r#"{"data":{"data":{"key":"${github_app:other}"}}}"#, None).await;
        let dir = TestDir::new();
        let clients = clients(&dir, mock.address.clone(), 0);
        let source: ValueSource<String> =
            serde_yaml::from_str("vault: test\nmount: secret/team\npath: github/ci\nkey: key\n")
                .unwrap();
        source.validate(&clients).unwrap();
        assert_eq!(
            source.resolve(&clients).await.unwrap(),
            "${github_app:other}"
        );
        mock.respond(StatusCode::OK, r#"{"data":{"data":{"key":"rotated"}}}"#);
        assert_eq!(source.resolve(&clients).await.unwrap(), "rotated");
        assert_eq!(mock.state.lock().unwrap().requests.len(), 2);
        let wrong_type: ValueSource<u64> = ValueSource::Vault(match source {
            ValueSource::Vault(r) => r,
            _ => unreachable!(),
        });
        let error = wrong_type.resolve(&clients).await.unwrap_err();
        assert!(!error.contains("rotated"));
    }

    #[tokio::test]
    async fn zero_ttl_still_coalesces_simultaneous_requests() {
        let mock = Mock::start(r#"{"data":{"data":{"key":"value"}}}"#, None).await;
        mock.state.lock().unwrap().delay = Duration::from_millis(50);
        let dir = TestDir::new();
        let clients = clients(&dir, mock.address.clone(), 0);
        let mut tasks = tokio::task::JoinSet::new();
        for _ in 0..16 {
            let clients = clients.clone();
            tasks.spawn(async move { clients.get(&location(VaultEngine::Kv2)).await.unwrap() });
        }
        while let Some(result) = tasks.join_next().await {
            assert_eq!(result.unwrap()["key"], "value");
        }
        assert_eq!(mock.state.lock().unwrap().requests.len(), 1);
        clients.get(&location(VaultEngine::Kv2)).await.unwrap();
        assert_eq!(mock.state.lock().unwrap().requests.len(), 2);
    }

    #[tokio::test]
    async fn refuses_lease_that_expires_while_request_is_in_flight() {
        let mock = Mock::start(r#"{"lease_duration":1,"data":{"key":"too-late"}}"#, None).await;
        mock.state.lock().unwrap().delay = Duration::from_millis(1000);
        let dir = TestDir::new();
        let clients = clients(&dir, mock.address.clone(), 0);
        let error = clients
            .get(&location(VaultEngine::Generic))
            .await
            .unwrap_err();
        assert!(error.contains("expir"));
        assert!(!error.contains("too-late"));
    }

    #[tokio::test]
    async fn lease_expiration_refreshes_and_failed_refresh_never_serves_stale() {
        let mock = Mock::start(
            r#"{"lease_duration":1,"data":{"access_key":"first"}}"#,
            None,
        )
        .await;
        let dir = TestDir::new();
        let clients = clients(&dir, mock.address.clone(), 60);
        let loc = location(VaultEngine::Generic);
        assert_eq!(clients.get(&loc).await.unwrap()["access_key"], "first");
        mock.respond(
            StatusCode::OK,
            r#"{"lease_duration":1,"data":{"access_key":"second"}}"#,
        );
        assert_eq!(clients.get(&loc).await.unwrap()["access_key"], "first");
        tokio::time::sleep(Duration::from_millis(1000)).await;
        assert_eq!(clients.get(&loc).await.unwrap()["access_key"], "second");
        tokio::time::sleep(Duration::from_millis(1000)).await;
        mock.respond(StatusCode::FORBIDDEN, "sensitive response content");
        let error = clients.get(&loc).await.unwrap_err();
        assert!(!error.contains("sensitive"));
        let state = mock.state.lock().unwrap();
        assert_eq!(state.requests.len(), 3);
        assert_eq!(state.requests[0].0, "/v1/secret/team/github/ci");
    }

    #[tokio::test]
    async fn rejects_expired_malformed_and_oversized_responses_without_secrets_in_errors() {
        let mock = Mock::start(
            r#"{"data":{"data":{"expiration":"2000-01-01T00:00:00Z","key":"secret-value"}}}"#,
            None,
        )
        .await;
        let dir = TestDir::new();
        let clients = clients(&dir, mock.address.clone(), 0);
        let loc = location(VaultEngine::Kv2);
        assert!(clients.get(&loc).await.unwrap_err().contains("expired"));
        mock.respond(
            StatusCode::OK,
            r#"{"data":{"data":{"expires_at":"secret-value"}}}"#,
        );
        assert!(!clients
            .get(&loc)
            .await
            .unwrap_err()
            .contains("secret-value"));
        mock.respond(
            StatusCode::OK,
            r#"{"lease_duration":"secret-value","data":{"data":{}}}"#,
        );
        assert!(!clients
            .get(&loc)
            .await
            .unwrap_err()
            .contains("secret-value"));
        mock.respond(
            StatusCode::OK,
            &format!("{{\"data\":\"{}\"}}", "x".repeat(MAX_RESPONSE_BYTES)),
        );
        assert!(clients.get(&loc).await.unwrap_err().contains("size limit"));
    }

    #[tokio::test]
    async fn absolute_expiration_caps_cache_lifetime() {
        let expires = (OffsetDateTime::now_utc() + time::Duration::seconds(1))
            .format(&Rfc3339)
            .unwrap();
        let mock = Mock::start(
            &format!(r#"{{"data":{{"expiration":"{expires}","key":"first"}}}}"#),
            None,
        )
        .await;
        let dir = TestDir::new();
        let clients = clients(&dir, mock.address.clone(), 60);
        let loc = location(VaultEngine::Generic);
        assert_eq!(clients.get(&loc).await.unwrap()["key"], "first");
        mock.respond(StatusCode::OK, r#"{"data":{"key":"second"}}"#);
        tokio::time::sleep(Duration::from_millis(1050)).await;
        assert_eq!(clients.get(&loc).await.unwrap()["key"], "second");
    }

    #[tokio::test]
    async fn https_uses_supplied_trust_roots() {
        let generated = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
        let certificate = generated.cert.der().clone();
        let private_key =
            rustls::pki_types::PrivatePkcs8KeyDer::from(generated.key_pair.serialize_der()).into();
        let server_config = rustls::ServerConfig::builder_with_provider(
            rustls::crypto::aws_lc_rs::default_provider().into(),
        )
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![certificate.clone()], private_key)
        .unwrap();
        let mock = Mock::start(
            r#"{"data":{"data":{"key":"trusted"}}}"#,
            Some(TlsAcceptor::from(Arc::new(server_config))),
        )
        .await;
        let dir = TestDir::new();
        let configs = HashMap::from([("test".into(), config(mock.address.clone(), 0))]);
        let untrusted = VaultClients::new(&configs, &dir.0, tls()).unwrap();
        assert!(untrusted.get(&location(VaultEngine::Kv2)).await.is_err());
        let mut roots = rustls::RootCertStore::empty();
        roots.add(certificate).unwrap();
        let trusted = VaultClients::new(&configs, &dir.0, tls_with_roots(roots)).unwrap();
        assert_eq!(
            trusted.get(&location(VaultEngine::Kv2)).await.unwrap()["key"],
            "trusted"
        );
    }
}
