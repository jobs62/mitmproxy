//! GitHub App helper: forge a JWT, exchange it for an installation access
//! token, cache until shortly before expiry.

use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{RsaKeyPair, RSA_PKCS1_SHA256};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use bytes::{Bytes, BytesMut};
use http::{Request, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use serde::Deserialize;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio_rustls::TlsConnector;

use crate::vault::{ValueSource, VaultClients};

const TOKEN_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_TOKEN_RESPONSE_BYTES: usize = 1024 * 1024;

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

struct Cached {
    token: String,
    expires_at_unix: i64,
}

struct Credentials {
    app_id: u64,
    installation_id: u64,
    key: RsaKeyPair,
    // Static credentials never need to be compared after startup.
    private_key: Option<String>,
}

enum CredentialsSource {
    Static,
    Dynamic {
        app_id: ValueSource<u64>,
        installation_id: ValueSource<u64>,
        private_key: ValueSource<String>,
        vaults: Arc<VaultClients>,
    },
}

struct State {
    credentials: Option<Credentials>,
    cache: Option<Cached>,
}

impl State {
    fn update_credentials(
        &mut self,
        app_id: u64,
        installation_id: u64,
        private_key: String,
    ) -> Result<(), String> {
        let same_key = self.credentials.as_ref().is_some_and(|credentials| {
            credentials.private_key.as_deref() == Some(private_key.as_str())
        });
        if same_key {
            let credentials = self.credentials.as_mut().unwrap();
            if credentials.app_id != app_id || credentials.installation_id != installation_id {
                self.cache = None;
                credentials.app_id = app_id;
                credentials.installation_id = installation_id;
            }
            return Ok(());
        }

        // A failed rotation must not leave the old token or key usable.
        self.cache = None;
        self.credentials = None;
        let key =
            parse_key(&private_key).map_err(|_| "invalid GitHub App private key".to_string())?;
        self.credentials = Some(Credentials {
            app_id,
            installation_id,
            key,
            private_key: Some(private_key),
        });
        Ok(())
    }
}

pub struct GithubApp {
    source: CredentialsSource,
    rng: SystemRandom,
    tls: Arc<rustls::ClientConfig>,
    // Serializes source resolution and token refresh without blocking a runtime thread.
    state: Mutex<State>,
}

impl std::fmt::Debug for GithubApp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GithubApp").finish_non_exhaustive()
    }
}

fn parse_key(pem: &str) -> Result<RsaKeyPair, String> {
    use rustls::pki_types::pem::PemObject;
    let der = rustls::pki_types::PrivateKeyDer::from_pem_slice(pem.as_bytes())
        .map_err(|_| "invalid private key PEM (expected PKCS#1 or PKCS#8)".to_string())?;
    match der {
        rustls::pki_types::PrivateKeyDer::Pkcs1(key) => {
            RsaKeyPair::from_der(key.secret_pkcs1_der())
        }
        rustls::pki_types::PrivateKeyDer::Pkcs8(key) => {
            RsaKeyPair::from_pkcs8(key.secret_pkcs8_der())
        }
        _ => return Err("expected an RSA PKCS#1 or PKCS#8 private key".to_string()),
    }
    .map_err(|_| "invalid RSA PKCS#1 or PKCS#8 private key".to_string())
}

#[derive(Deserialize)]
struct TokenResponse {
    token: String,
    expires_at: String,
}

impl GithubApp {
    pub fn new(
        app_id: u64,
        installation_id: u64,
        pem: &str,
        tls: Arc<rustls::ClientConfig>,
    ) -> Result<Self, String> {
        let key = parse_key(pem)?;
        Ok(Self {
            source: CredentialsSource::Static,
            rng: SystemRandom::new(),
            tls,
            state: Mutex::new(State {
                credentials: Some(Credentials {
                    app_id,
                    installation_id,
                    key,
                    private_key: None,
                }),
                cache: None,
            }),
        })
    }

    pub fn new_dynamic(
        app_id: ValueSource<u64>,
        installation_id: ValueSource<u64>,
        private_key: ValueSource<String>,
        vaults: Arc<VaultClients>,
        tls: Arc<rustls::ClientConfig>,
    ) -> Self {
        Self {
            source: CredentialsSource::Dynamic {
                app_id,
                installation_id,
                private_key,
                vaults,
            },
            rng: SystemRandom::new(),
            tls,
            state: Mutex::new(State {
                credentials: None,
                cache: None,
            }),
        }
    }

    /// RS256 JWT for the GitHub API (iss = app id, 10 min validity).
    fn jwt(&self, credentials: &Credentials) -> Result<String, String> {
        let now = now_unix();
        let header = serde_json::json!({"alg": "RS256", "typ": "JWT"});
        let claims = serde_json::json!({
            "iat": now - 60,
            "exp": now + 600,
            "iss": credentials.app_id.to_string(),
        });
        let signing_input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header.to_string()),
            URL_SAFE_NO_PAD.encode(claims.to_string()),
        );
        let mut sig = vec![0u8; credentials.key.public_modulus_len()];
        credentials
            .key
            .sign(
                &RSA_PKCS1_SHA256,
                &self.rng,
                signing_input.as_bytes(),
                &mut sig,
            )
            .map_err(|e| format!("JWT signing failed: {e}"))?;
        Ok(format!("{}.{}", signing_input, URL_SAFE_NO_PAD.encode(sig)))
    }

    /// Installation access token, cached until 60s before expiry.
    pub async fn token(&self) -> Result<String, String> {
        self.token_with(|jwt, installation_id| async move {
            self.fetch_token(&jwt, installation_id).await
        })
        .await
    }

    async fn token_with<F, Fut>(&self, fetch: F) -> Result<String, String>
    where
        F: FnOnce(String, u64) -> Fut,
        Fut: Future<Output = Result<Cached, String>>,
    {
        let mut state = self.state.lock().await;
        let mut validity = [None, None, None];
        if let CredentialsSource::Dynamic {
            app_id,
            installation_id,
            private_key,
            vaults,
        } = &self.source
        {
            let resolved = tokio::try_join!(
                async {
                    app_id
                        .resolve_checked(vaults)
                        .await
                        .map_err(|e| format!("failed to resolve GitHub App app_id: {e}"))
                },
                async {
                    installation_id
                        .resolve_checked(vaults)
                        .await
                        .map_err(|e| format!("failed to resolve GitHub App installation_id: {e}"))
                },
                async {
                    private_key
                        .resolve_checked(vaults)
                        .await
                        .map_err(|e| format!("failed to resolve GitHub App private key: {e}"))
                },
            );
            let (app_id, installation_id, private_key) = match resolved {
                Ok(credentials) => credentials,
                Err(error) => {
                    state.cache = None;
                    state.credentials = None;
                    return Err(error);
                }
            };
            validity = [
                Some(app_id.validity),
                Some(installation_id.validity),
                Some(private_key.validity),
            ];
            if validity.iter().flatten().any(|validity| !validity.valid()) {
                state.cache = None;
                state.credentials = None;
                return Err("Vault credentials expired during resolution".into());
            }
            state.update_credentials(app_id.value, installation_id.value, private_key.value)?;
        }

        if let Some(cached) = &state.cache {
            if now_unix() + 60 < cached.expires_at_unix {
                return Ok(cached.token.clone());
            }
        }
        state.cache = None;
        let credentials = state.credentials.as_ref().unwrap();
        let jwt = self.jwt(credentials)?;
        let installation_id = credentials.installation_id;
        let fetched =
            tokio::time::timeout(TOKEN_REQUEST_TIMEOUT, fetch(jwt, installation_id))
                .await
                .map_err(|_| "GitHub token request timed out".to_string())??;
        if validity.iter().flatten().any(|validity| !validity.valid()) {
            state.credentials = None;
            return Err("Vault credentials expired during token retrieval".into());
        }
        if now_unix() + 60 >= fetched.expires_at_unix {
            return Err("installation token is expired or too close to expiry".to_string());
        }
        let token = fetched.token.clone();
        state.cache = Some(fetched);
        Ok(token)
    }

    async fn fetch_token(&self, jwt: &str, installation_id: u64) -> Result<Cached, String> {
        let stream = TcpStream::connect("api.github.com:443")
            .await
            .map_err(|e| format!("connect api.github.com: {e}"))?;
        let server_name = rustls::pki_types::ServerName::try_from("api.github.com")
            .map_err(|e| e.to_string())?
            .to_owned();
        let tls_stream = TlsConnector::from(self.tls.clone())
            .connect(server_name, stream)
            .await
            .map_err(|e| format!("TLS api.github.com: {e}"))?;
        self.exchange_token(jwt, installation_id, TokioIo::new(tls_stream))
            .await
    }

    async fn exchange_token<T>(
        &self,
        jwt: &str,
        installation_id: u64,
        io: T,
    ) -> Result<Cached, String>
    where
        T: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
    {
        let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
            .await
            .map_err(|e| e.to_string())?;
        let _task = ConnectionTask(tokio::spawn(async move {
            let _ = conn.await;
        }));

        let req = Request::post(format!(
            "https://api.github.com/app/installations/{}/access_tokens",
            installation_id
        ))
        .header(http::header::HOST, "api.github.com")
        .header("authorization", format!("Bearer {jwt}"))
        .header("accept", "application/vnd.github+json")
        .header("user-agent", "mitmproxy-rs")
        .header("content-length", "0")
        .body(Full::new(Bytes::new()))
        .map_err(|e| e.to_string())?;
        let res = sender.send_request(req).await.map_err(|e| e.to_string())?;
        let status = res.status();
        if status != StatusCode::CREATED {
            return Err(format!("installation token request failed: {status}"));
        }
        let mut body = res.into_body();
        let mut bytes = BytesMut::new();
        while let Some(frame) = body.frame().await {
            let frame = frame.map_err(|e| e.to_string())?;
            if let Some(data) = frame.data_ref() {
                if data.len() > MAX_TOKEN_RESPONSE_BYTES - bytes.len() {
                    return Err("GitHub token response exceeds size limit".to_string());
                }
                bytes.extend_from_slice(data);
            }
        }
        let parsed: TokenResponse =
            serde_json::from_slice(&bytes).map_err(|e| format!("bad token response: {e}"))?;
        let expires_at_unix = OffsetDateTime::parse(&parsed.expires_at, &Rfc3339)
            .map_err(|_| "bad token expiry".to_string())?
            .unix_timestamp();
        Ok(Cached {
            token: parsed.token,
            expires_at_unix,
        })
    }
}

struct ConnectionTask(tokio::task::JoinHandle<()>);

impl Drop for ConnectionTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048
    const TEST_KEY: &str = include_str!("../tests/fixtures/github-app-test-key.pem");
    const ROTATED_KEY: &str = "-----BEGIN PRIVATE KEY-----\n\
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC2z1ALmVhGdaY9\n\
i1NvM/5fVVhc0NmOiAHkeKklBu5WOTL4RxwW+WIaWzWh4lBw98AE1SBpEfGyFjVl\n\
OxjXUy6COO0jpO1/B5RVvpq+8X27UQqBy6ofqsMY3Cuub1+tMO9269rrbTsVi/s2\n\
OGB/t5l1faug049CDgqBnk1YTk9gPZAqFpyeGYedvnJopGSnRqJ8+vTUwC0Z/31H\n\
X6jrUEWSVVvHdiLv3+qpeUj1BQi/wnBxETB9L4YuLcuCjTYzue3Wjdg58HpWyBs5\n\
jQUY9OXGjK8Q+XEhKFk5XnMUDOFcIvP8wFOTwIEacoZq1Rtc7nTPHO6HZgiGoGIb\n\
K7GHZN35AgMBAAECggEAPiH/GDohxSzmeCN7E6At1DQbKMy5LNbwIbma76FH71lY\n\
iAcPNoXDQKcAdwmHAqZKBrpzXhLBvaALvODVpBW7CHqVqtg6+kJWub/jM4O7kqdM\n\
NWpF46Zz0ea/F/X1pFUuBpLKINtKyht+IeMOdUovJ74zT6GoHrDMBFsL+bgABXrE\n\
CD6lagsWQBAsY1QFlo8DFOjtyQZhfmPKHSDmR5xYSqb7SGIIBxO51U8PHY4i/Gib\n\
5B6HYSuFu/SPWDNEbII96jRVL2HTA7y/93iwhKSs6ueD+70H98OuvcX+4bBzDRwu\n\
rLpiPyLnMW+FLZhV1ykZuIgkDAfy4vJ/Y3FpT6DJ+wKBgQDcoghVdrRSTzeWqHRD\n\
Ll+RUvHFE1EGcvwCBkGtge5tRn0jQ1JHW0GhiC+SXTmpajwb+iBOu1afVWKteSMN\n\
EBEXquzK2Jpqvwm5sK/L2RzhKZrloNOh8ZIc4ZmyGIiaFQscJbAad8kPsHtv+pNd\n\
ygpCM+X0DBxWJ7u3vdYlt0JlWwKBgQDUHShdeg73qCHu+ns6CxYQ3z1T75xqcj8D\n\
1PlTiiFF12rySMOJRzdN0xLmAAbmVHRtG9Bs/f8vl4EX7N7hvekQ3xDeWrLp6wkv\n\
tE++0Rhsg6etAGbFWyNBGffbAw1i/4AzoqqRcCx9of8mDl2Ghz50CjuNPqgkIRRk\n\
U8BXceQmOwKBgCQP9/zAIkkx2YwujJJOiiBexlXICn5bXQWXsDSEAEysMNgKsPAo\n\
4llcwSnTQxGF471O7Ojxhf8VHcPtAOWpsqGDtqCRNuwrvZM0ZgeTvTywaDkQSIc3\n\
zQIbfdu2Vt2YgvBe2KH64kpGNmbfNicmVvbrNLLnJ9qNNAmcZdxUT+3xAoGAA4cg\n\
nr1i9leDiPf9iK+ahFlSKc04asTPq36lTvBjMUgt7S2souHeV5sFG3IwqzAIZ7Ao\n\
vUdUMTRx3zX/Vv3TnIY5P5l+lElmc7aqBOBxaYyfA0+YZfvoEDMgXjIkzNq3BSTV\n\
dWnKM6S4G6ftgklJjqCE8QpzvXYXYrvJ3Sp1wvUCgYEAsFo45Dg2eTfqABIkgNCQ\n\
U3X3FbieRAWdTCKciwHC8ut3tbh4cEC6PzvOHsDhg9YMz1oTLbejO/dVpZ8vuH3S\n\
kVfQZe/FxxelcYWy4kHL7U+NlmZfvMw6zaFF7wRJB70VT6xk28o2+VbDpKOY7WLD\n\
DaWAtMSgSjTV5X4ZIsugo2Q=\n\
-----END PRIVATE KEY-----\n";
    // Same key as TEST_KEY, converted with openssl pkey -traditional.
    const TEST_KEY_PKCS1: &str = include_str!("../tests/fixtures/github-app-test-key-pkcs1.pem");

    use std::collections::HashMap;
    use std::io::Write as _;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex as StdMutex;

    use crate::vault::VaultConfig;
    use hyper::service::service_fn;
    use serde_json::{json, Value};
    use tokio::net::TcpListener;

    fn tls() -> Arc<rustls::ClientConfig> {
        Arc::new(
            rustls::ClientConfig::builder_with_provider(
                rustls::crypto::aws_lc_rs::default_provider().into(),
            )
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth(),
        )
    }

    #[tokio::test]
    async fn token_exchange_sends_host_header() {
        use std::convert::Infallible;

        let (client, server) = tokio::io::duplex(4096);
        let server = tokio::spawn(async move {
            hyper::server::conn::http1::Builder::new()
                .serve_connection(
                    TokioIo::new(server),
                    service_fn(|req: Request<hyper::body::Incoming>| async move {
                        let valid = req.method() == http::Method::POST
                            && req.uri().path() == "/app/installations/7/access_tokens"
                            && req.headers().get(http::header::HOST).is_some_and(|v| v == "api.github.com")
                            && req.headers().get(http::header::AUTHORIZATION).is_some_and(|v| v == "Bearer test-jwt");
                        let (status, body) = if valid {
                            (StatusCode::CREATED, r#"{"token":"installation-token","expires_at":"2030-01-01T00:00:00Z"}"#)
                        } else {
                            (StatusCode::BAD_REQUEST, "invalid request")
                        };
                        Ok::<_, Infallible>(http::Response::builder()
                            .status(status)
                            .body(Full::new(Bytes::from_static(body.as_bytes())))
                            .unwrap())
                    }),
                )
                .await
                .unwrap();
        });

        let app = GithubApp::new(42, 7, TEST_KEY, tls()).unwrap();
        let token = app
            .exchange_token("test-jwt", 7, TokioIo::new(client))
            .await
            .unwrap();
        assert_eq!(token.token, "installation-token");
        assert_eq!(token.expires_at_unix, 1_893_456_000);
        server.await.unwrap();
    }

    struct TokenFile(PathBuf);

    impl TokenFile {
        fn new() -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let path = std::env::temp_dir().join(format!(
                "mitmproxy-github-vault-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed),
            ));
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
                .unwrap();
            file.write_all(b"test-vault-token").unwrap();
            Self(path)
        }
    }

    impl Drop for TokenFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    type VaultData = Arc<StdMutex<Option<Value>>>;

    async fn mock_vault(initial: Value) -> (String, VaultData, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = format!("http://{}", listener.local_addr().unwrap());
        let data = Arc::new(StdMutex::new(Some(initial)));
        let server_data = data.clone();
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let data = server_data.clone();
                tokio::spawn(async move {
                    let service = service_fn(move |_request: Request<hyper::body::Incoming>| {
                        let data = data.lock().unwrap().clone();
                        async move {
                            let (status, body) = match data {
                                Some(data) => {
                                    (StatusCode::OK, json!({"data": {"data": data}}).to_string())
                                }
                                None => (StatusCode::SERVICE_UNAVAILABLE, String::new()),
                            };
                            Ok::<_, std::convert::Infallible>(
                                http::Response::builder()
                                    .status(status)
                                    .body(Full::new(Bytes::from(body)))
                                    .unwrap(),
                            )
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        });
        (address, data, task)
    }

    fn vault_source<T>(key: &str) -> ValueSource<T> {
        ValueSource::Vault(
            serde_json::from_value(json!({
                "vault": "test",
                "mount": "secret",
                "path": "github/app",
                "key": key,
            }))
            .unwrap(),
        )
    }

    fn credentials(app_id: u64, installation_id: u64, private_key: &str) -> Value {
        json!({"app_id": app_id, "installation_id": installation_id, "private_key": private_key})
    }

    fn verified_claims(jwt: &str, private_key: &str) -> Value {
        let mut parts = jwt.split('.');
        let header = parts.next().unwrap();
        let payload = parts.next().unwrap();
        let signature = URL_SAFE_NO_PAD.decode(parts.next().unwrap()).unwrap();
        assert!(parts.next().is_none());
        let key = parse_key(private_key).unwrap();
        use aws_lc_rs::signature::KeyPair as _;
        let public = aws_lc_rs::signature::UnparsedPublicKey::new(
            &aws_lc_rs::signature::RSA_PKCS1_2048_8192_SHA256,
            key.public_key().as_ref(),
        );
        public
            .verify(format!("{header}.{payload}").as_bytes(), &signature)
            .unwrap();
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap()
    }

    async fn fake_token(app: &GithubApp, fetches: &AtomicUsize) -> Result<String, String> {
        fake_token_with_key(app, fetches, TEST_KEY).await
    }

    async fn fake_token_with_key(
        app: &GithubApp,
        fetches: &AtomicUsize,
        private_key: &str,
    ) -> Result<String, String> {
        app.token_with(|jwt, installation_id| async move {
            let claims = verified_claims(&jwt, private_key);
            let issuer = claims["iss"].as_str().unwrap();
            let count = fetches.fetch_add(1, Ordering::SeqCst);
            tokio::task::yield_now().await;
            Ok(Cached {
                token: format!("{issuer}/{installation_id}/{count}"),
                expires_at_unix: now_unix() + 3600,
            })
        })
        .await
    }

    #[test]
    fn jwt_is_valid_rs256() {
        for pem in [TEST_KEY, TEST_KEY_PKCS1] {
            let app = GithubApp::new(42, 7, pem, tls()).unwrap();
            let state = app.state.try_lock().unwrap();
            let jwt = app.jwt(state.credentials.as_ref().unwrap()).unwrap();
            assert_eq!(verified_claims(&jwt, TEST_KEY)["iss"], "42");
        }
    }

    #[test]
    fn static_constructor_rejects_invalid_pem() {
        for pem in [
            "invalid",
            "-----BEGIN PRIVATE KEY-----\nsecret-invalid-base64!\n-----END PRIVATE KEY-----",
            "-----BEGIN RSA PRIVATE KEY-----\nAA==\n-----END RSA PRIVATE KEY-----",
        ] {
            let error = GithubApp::new(42, 7, pem, tls()).err().unwrap();
            assert!(!error.contains("secret-invalid-base64"));
            assert!(!error.contains("AA=="));
        }
    }

    #[tokio::test]
    async fn dynamic_literals_resolve_without_vault_access() {
        let tls = tls();
        let vaults =
            Arc::new(VaultClients::new(&HashMap::new(), Path::new("."), tls.clone()).unwrap());
        for pem in [TEST_KEY, TEST_KEY_PKCS1] {
            let app = GithubApp::new_dynamic(
                ValueSource::Literal(42),
                ValueSource::Literal(7),
                ValueSource::Literal(pem.to_string()),
                vaults.clone(),
                tls.clone(),
            );
            let fetches = AtomicUsize::new(0);
            assert_eq!(fake_token(&app, &fetches).await.unwrap(), "42/7/0");
            assert_eq!(fake_token(&app, &fetches).await.unwrap(), "42/7/0");
            assert_eq!(fetches.load(Ordering::SeqCst), 1);
        }
    }

    #[tokio::test]
    async fn dynamic_vault_rotation_and_errors_invalidate_cached_tokens() {
        let token_file = TokenFile::new();
        let (address, data, server) = mock_vault(credentials(42, 7, TEST_KEY)).await;
        let tls = tls();
        let configs = HashMap::from([(
            "test".to_string(),
            VaultConfig {
                address,
                token_file: token_file.0.clone(),
                cache_ttl_seconds: 0,
            },
        )]);
        let vaults = Arc::new(VaultClients::new(&configs, Path::new("."), tls.clone()).unwrap());
        let app = GithubApp::new_dynamic(
            vault_source("app_id"),
            vault_source("installation_id"),
            vault_source("private_key"),
            vaults,
            tls,
        );
        let fetches = AtomicUsize::new(0);

        let (first, second, third) = tokio::join!(
            fake_token(&app, &fetches),
            fake_token(&app, &fetches),
            fake_token(&app, &fetches),
        );
        assert_eq!(first.unwrap(), "42/7/0");
        assert_eq!(second.unwrap(), "42/7/0");
        assert_eq!(third.unwrap(), "42/7/0");
        assert_eq!(fetches.load(Ordering::SeqCst), 1);

        *data.lock().unwrap() = Some(credentials(43, 7, TEST_KEY));
        assert_eq!(fake_token(&app, &fetches).await.unwrap(), "43/7/1");
        *data.lock().unwrap() = Some(credentials(43, 8, TEST_KEY));
        assert_eq!(fake_token(&app, &fetches).await.unwrap(), "43/8/2");
        *data.lock().unwrap() = Some(credentials(43, 8, ROTATED_KEY));
        assert_eq!(
            fake_token_with_key(&app, &fetches, ROTATED_KEY)
                .await
                .unwrap(),
            "43/8/3"
        );

        *data.lock().unwrap() = Some(credentials(43, 8, "invalid"));
        assert!(fake_token(&app, &fetches).await.is_err());
        *data.lock().unwrap() = Some(credentials(43, 8, ROTATED_KEY));
        assert_eq!(
            fake_token_with_key(&app, &fetches, ROTATED_KEY)
                .await
                .unwrap(),
            "43/8/4"
        );

        *data.lock().unwrap() = None;
        assert!(fake_token(&app, &fetches).await.is_err());
        *data.lock().unwrap() = Some(credentials(43, 8, ROTATED_KEY));
        assert_eq!(
            fake_token_with_key(&app, &fetches, ROTATED_KEY)
                .await
                .unwrap(),
            "43/8/5"
        );

        let mut expired = credentials(43, 8, ROTATED_KEY);
        expired["expires_at"] = json!("2000-01-01T00:00:00Z");
        *data.lock().unwrap() = Some(expired);
        assert!(fake_token(&app, &fetches).await.is_err());
        *data.lock().unwrap() = Some(credentials(43, 8, ROTATED_KEY));
        assert_eq!(
            fake_token_with_key(&app, &fetches, ROTATED_KEY)
                .await
                .unwrap(),
            "43/8/6"
        );
        server.abort();
    }

    #[tokio::test]
    async fn vault_credentials_expiring_during_github_fetch_are_not_used() {
        let token_file = TokenFile::new();
        let mut values = credentials(42, 7, TEST_KEY);
        values["expires_at"] = json!((OffsetDateTime::now_utc() + time::Duration::seconds(2))
            .format(&Rfc3339)
            .unwrap());
        let (address, _, server) = mock_vault(values).await;
        let tls = tls();
        let configs = HashMap::from([(
            "test".to_string(),
            VaultConfig {
                address,
                token_file: token_file.0.clone(),
                cache_ttl_seconds: 60,
            },
        )]);
        let vaults = Arc::new(VaultClients::new(&configs, Path::new("."), tls.clone()).unwrap());
        let app = GithubApp::new_dynamic(
            vault_source("app_id"),
            vault_source("installation_id"),
            vault_source("private_key"),
            vaults,
            tls,
        );
        let fetches = AtomicUsize::new(0);
        let result = app
            .token_with(|_, _| async {
                fetches.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(std::time::Duration::from_millis(2100)).await;
                Ok(Cached {
                    token: "should-not-be-served".to_string(),
                    expires_at_unix: now_unix() + 3600,
                })
            })
            .await;
        assert!(result.is_err());
        assert_eq!(fetches.load(Ordering::SeqCst), 1);
        assert!(app.state.lock().await.cache.is_none());
        server.abort();
    }

    #[tokio::test]
    async fn tokens_without_safe_remaining_lifetime_are_not_returned() {
        let app = GithubApp::new(42, 7, TEST_KEY, tls()).unwrap();
        let too_short = app.token_with(|_, _| async {
            Ok(Cached {
                token: "too-short".to_string(),
                expires_at_unix: now_unix() + 60,
            })
        });
        assert!(too_short.await.is_err());

        app.state.lock().await.cache = Some(Cached {
            token: "expired".to_string(),
            expires_at_unix: now_unix() - 1,
        });
        let fresh = app.token_with(|_, _| async {
            Ok(Cached {
                token: "fresh".to_string(),
                expires_at_unix: now_unix() + 3600,
            })
        });
        assert_eq!(fresh.await.unwrap(), "fresh");
    }
}
