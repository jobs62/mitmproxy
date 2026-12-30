//! GitHub App helper: forge a JWT, exchange it for an installation access
//! token, cache until shortly before expiry.

use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{RsaKeyPair, RSA_PKCS1_SHA256};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use bytes::Bytes;
use http::{Request, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use serde::Deserialize;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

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

pub struct GithubApp {
    app_id: u64,
    installation_id: u64,
    key: RsaKeyPair,
    rng: SystemRandom,
    tls: Arc<rustls::ClientConfig>,
    cache: Mutex<Option<Cached>>,
}

impl std::fmt::Debug for GithubApp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GithubApp")
            .field("app_id", &self.app_id)
            .field("installation_id", &self.installation_id)
            .finish()
    }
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
        pkcs8_pem: &str,
        tls: Arc<rustls::ClientConfig>,
    ) -> Result<Self, String> {
        use rustls::pki_types::pem::PemObject;
        let der = rustls::pki_types::PrivatePkcs8KeyDer::from_pem_slice(pkcs8_pem.as_bytes())
            .map_err(|e| format!("invalid PKCS#8 PEM: {e}"))?;
        let key = RsaKeyPair::from_pkcs8(der.secret_pkcs8_der())
            .map_err(|_| "not an RSA PKCS#8 key".to_string())?;
        Ok(Self {
            app_id,
            installation_id,
            key,
            rng: SystemRandom::new(),
            tls,
            cache: Mutex::new(None),
        })
    }

    /// RS256 JWT for the GitHub API (iss = app id, 10 min validity).
    fn jwt(&self) -> Result<String, String> {
        let now = now_unix();
        let header = serde_json::json!({"alg": "RS256", "typ": "JWT"});
        let claims = serde_json::json!({
            "iat": now - 60,
            "exp": now + 600,
            "iss": self.app_id.to_string(),
        });
        let signing_input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header.to_string()),
            URL_SAFE_NO_PAD.encode(claims.to_string()),
        );
        let mut sig = vec![0u8; self.key.public_modulus_len()];
        self.key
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
        if let Some(c) = &*self.cache.lock().unwrap() {
            if now_unix() + 60 < c.expires_at_unix {
                return Ok(c.token.clone());
            }
        }
        let jwt = self.jwt()?;
        let fetched = self.fetch_token(&jwt).await?;
        let token = fetched.token.clone();
        *self.cache.lock().unwrap() = Some(fetched);
        Ok(token)
    }

    async fn fetch_token(&self, jwt: &str) -> Result<Cached, String> {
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
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls_stream))
            .await
            .map_err(|e| e.to_string())?;
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let req = Request::post(format!(
            "https://api.github.com/app/installations/{}/access_tokens",
            self.installation_id
        ))
        .header("authorization", format!("Bearer {jwt}"))
        .header("accept", "application/vnd.github+json")
        .header("user-agent", "mitmproxy-rs")
        .header("content-length", "0")
        .body(
            Full::new(Bytes::new())
                .map_err(
                    |never| -> Box<dyn std::error::Error + Send + Sync> { match never {} },
                )
                .boxed(),
        )
        .map_err(|e| e.to_string())?;
        let res = sender.send_request(req).await.map_err(|e| e.to_string())?;
        let status = res.status();
        let body = res
            .into_body()
            .collect()
            .await
            .map_err(|e| e.to_string())?
            .to_bytes();
        if status != StatusCode::CREATED {
            return Err(format!(
                "installation token request failed: {status} {}",
                String::from_utf8_lossy(&body)
            ));
        }
        let parsed: TokenResponse =
            serde_json::from_slice(&body).map_err(|e| format!("bad token response: {e}"))?;
        let expires_at_unix = OffsetDateTime::parse(&parsed.expires_at, &Rfc3339)
            .map_err(|e| format!("bad expires_at {:?}: {e}", parsed.expires_at))?
            .unix_timestamp();
        Ok(Cached {
            token: parsed.token,
            expires_at_unix,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048
    const TEST_KEY: &str = include_str!("../tests/fixtures/github-app-test-key.pem");

    #[test]
    fn jwt_is_valid_rs256() {
        let app = GithubApp::new(
            42,
            7,
            TEST_KEY,
            Arc::new(
                rustls::ClientConfig::builder_with_provider(
                    rustls::crypto::aws_lc_rs::default_provider().into(),
                )
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(rustls::RootCertStore::empty())
                .with_no_client_auth(),
            ),
        )
        .unwrap();
        let jwt = app.jwt().unwrap();
        let mut parts = jwt.split('.');
        let signing_input = format!("{}.{}", parts.next().unwrap(), parts.next().unwrap());
        let sig = URL_SAFE_NO_PAD.decode(parts.next().unwrap()).unwrap();
        assert!(parts.next().is_none());

        use rustls::pki_types::pem::PemObject;
        let key = RsaKeyPair::from_pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from_pem_slice(TEST_KEY.as_bytes())
                .unwrap()
                .secret_pkcs8_der(),
        )
        .unwrap();
        use aws_lc_rs::signature::KeyPair as _;
        let public = aws_lc_rs::signature::UnparsedPublicKey::new(
            &aws_lc_rs::signature::RSA_PKCS1_2048_8192_SHA256,
            key.public_key().as_ref(),
        );
        public.verify(signing_input.as_bytes(), &sig).unwrap();
    }
}
