//! In-memory CA and per-host certificate forgery.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DnType, IsCa, KeyPair, KeyUsagePurpose,
    PKCS_ECDSA_P256_SHA256,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

#[derive(Clone)]
pub struct Ca {
    cert: Arc<Certificate>,
    key_pair: Arc<KeyPair>,
    cache: Arc<Mutex<HashMap<String, Arc<rustls::sign::CertifiedKey>>>>,
}

impl Ca {
    fn new(cert: Certificate, key_pair: KeyPair) -> Self {
        Self {
            cert: Arc::new(cert),
            key_pair: Arc::new(key_pair),
            cache: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    fn ca_params() -> CertificateParams {
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params
            .distinguished_name
            .push(DnType::CommonName, "mitmproxy-rs CA");
        params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        params
    }

    /// Generate a fresh CA in memory.
    pub fn generate() -> Self {
        let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("CA keygen");
        let cert = Self::ca_params()
            .self_signed(&key_pair)
            .expect("CA self-sign");
        Self::new(cert, key_pair)
    }

    /// Load CA cert+key from PEM files, or generate and persist them.
    pub fn load_or_generate(
        cert_path: &std::path::Path,
        key_path: &std::path::Path,
    ) -> std::io::Result<Self> {
        match (cert_path.exists(), key_path.exists()) {
            (true, true) => {
                let cert_pem = std::fs::read_to_string(cert_path)?;
                let key_pem = std::fs::read_to_string(key_path)?;
                let key_pair = KeyPair::from_pem(&key_pem)
                    .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
                let original_der = CertificateDer::from_pem_slice(cert_pem.as_bytes())
                    .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
                let (_, original) = x509_parser::parse_x509_certificate(original_der.as_ref())
                    .map_err(|e| {
                        std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string())
                    })?;
                let private_key_public = key_pair.public_key_der();
                if original.public_key().raw != private_key_public.as_slice() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "CA certificate and private key do not match",
                    ));
                }
                let params = CertificateParams::from_ca_cert_pem(&cert_pem)
                    .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
                let cert = params
                    .self_signed(&key_pair)
                    .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
                tracing::info!(cert = %cert_path.display(), "loaded CA from disk");
                Ok(Self::new(cert, key_pair))
            }
            (false, false) => {
                let ca = Self::generate();
                std::fs::write(cert_path, ca.cert_pem())?;
                std::fs::write(key_path, ca.key_pair.serialize_pem())?;
                // Key must stay private.
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    std::fs::set_permissions(key_path, std::fs::Permissions::from_mode(0o600))?;
                }
                tracing::info!(
                    cert = %cert_path.display(),
                    key = %key_path.display(),
                    "generated CA and wrote it to disk — install the cert in the client trust store"
                );
                Ok(ca)
            }
            _ => Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "CA certificate and private key must either both exist or both be absent",
            )),
        }
    }

    /// PEM of the CA cert — install this in the client trust store.
    pub fn cert_pem(&self) -> String {
        self.cert.pem()
    }

    /// Server credentials for `host`, forged on demand and cached.
    pub fn certified_key(&self, host: &str) -> Arc<rustls::sign::CertifiedKey> {
        if let Some(k) = self.cache.lock().unwrap().get(host) {
            return k.clone();
        }
        let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("leaf keygen");
        let mut params = CertificateParams::new(vec![host.to_string()]).expect("leaf params");
        params
            .distinguished_name
            .push(DnType::CommonName, host.to_string());
        let cert = params
            .signed_by(&key_pair, &self.cert, &self.key_pair)
            .expect("leaf sign");

        let chain = vec![
            CertificateDer::from(cert.der().to_vec()),
            CertificateDer::from(self.cert.der().to_vec()),
        ];
        let key: PrivateKeyDer<'static> = PrivatePkcs8KeyDer::from(key_pair.serialize_der()).into();
        let signing_key =
            rustls::crypto::aws_lc_rs::sign::any_supported_type(&key).expect("signing key");
        let ck = Arc::new(rustls::sign::CertifiedKey::new(chain, signing_key));
        self.cache
            .lock()
            .unwrap()
            .insert(host.to_string(), ck.clone());
        ck
    }
}
