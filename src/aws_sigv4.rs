//! AWS Signature Version 4 signing (no AWS SDK; aws-lc-rs for HMAC/SHA256).

use aws_lc_rs::digest;
use aws_lc_rs::hmac;
use bytes::Bytes;
use http::HeaderValue;
use http_body_util::{BodyExt, Full};
use std::sync::Arc;
use time::macros::format_description;
use time::OffsetDateTime;

use crate::vault::{ValueSource, VaultClients, VaultLocation};

use crate::policy::BoxedBody;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn sha256_hex(data: &[u8]) -> String {
    hex(digest::digest(&digest::SHA256, data).as_ref())
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), data)
        .as_ref()
        .to_vec()
}

fn decode_query_component(input: &str) -> Result<Vec<u8>, String> {
    let bytes = input.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err("invalid percent escape in SigV4 query".into());
            }
            let high = (bytes[i + 1] as char)
                .to_digit(16)
                .ok_or("invalid percent escape in SigV4 query")?;
            let low = (bytes[i + 2] as char)
                .to_digit(16)
                .ok_or("invalid percent escape in SigV4 query")?;
            decoded.push(((high << 4) | low) as u8);
            i += 3;
        } else {
            decoded.push(bytes[i]);
            i += 1;
        }
    }
    Ok(decoded)
}

fn aws_uri_encode(input: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut encoded = String::with_capacity(input.len());
    for &byte in input {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            encoded.push(byte as char);
        } else {
            encoded.push('%');
            encoded.push(HEX[(byte >> 4) as usize] as char);
            encoded.push(HEX[(byte & 0x0f) as usize] as char);
        }
    }
    encoded
}

fn canonical_query(query: Option<&str>) -> Result<String, String> {
    let mut params = Vec::new();
    if let Some(query) = query {
        for param in query.split('&').filter(|param| !param.is_empty()) {
            let (name, value) = param.split_once('=').unwrap_or((param, ""));
            params.push((
                aws_uri_encode(&decode_query_component(name)?),
                aws_uri_encode(&decode_query_component(value)?),
            ));
        }
    }
    params.sort_unstable();
    Ok(params
        .into_iter()
        .map(|(name, value)| format!("{name}={value}"))
        .collect::<Vec<_>>()
        .join("&"))
}

#[derive(Debug)]
pub struct AwsSigner {
    pub access_key: String,
    pub secret_key: String,
    pub region: String,
    pub service: String,
    pub session_token: Option<String>,
}

pub enum AwsCredentialsSource {
    Fields {
        access_key: ValueSource<String>,
        secret_key: ValueSource<String>,
        session_token: Option<ValueSource<String>>,
    },
    Vault(VaultLocation),
}

pub enum AwsSignerProvider {
    Static(AwsSigner),
    Dynamic {
        credentials: AwsCredentialsSource,
        region: ValueSource<String>,
        service: ValueSource<String>,
        vaults: Arc<VaultClients>,
    },
}

impl AwsSignerProvider {
    pub fn new(
        credentials: AwsCredentialsSource,
        region: ValueSource<String>,
        service: ValueSource<String>,
        vaults: Arc<VaultClients>,
    ) -> Self {
        match (credentials, region, service) {
            (
                AwsCredentialsSource::Fields {
                    access_key: ValueSource::Literal(access_key),
                    secret_key: ValueSource::Literal(secret_key),
                    session_token: None,
                },
                ValueSource::Literal(region),
                ValueSource::Literal(service),
            ) => Self::Static(AwsSigner {
                access_key,
                secret_key,
                session_token: None,
                region,
                service,
            }),
            (
                AwsCredentialsSource::Fields {
                    access_key: ValueSource::Literal(access_key),
                    secret_key: ValueSource::Literal(secret_key),
                    session_token: Some(ValueSource::Literal(session_token)),
                },
                ValueSource::Literal(region),
                ValueSource::Literal(service),
            ) => Self::Static(AwsSigner {
                access_key,
                secret_key,
                session_token: Some(session_token),
                region,
                service,
            }),
            (credentials, region, service) => Self::Dynamic {
                credentials,
                region,
                service,
                vaults,
            },
        }
    }

    pub async fn sign(&self, req: &mut http::Request<BoxedBody>) -> Result<(), String> {
        match self {
            Self::Static(signer) => signer.sign(req).await,
            Self::Dynamic {
                credentials,
                region,
                service,
                vaults,
            } => {
                // Read the potentially slow request body and resolve non-credential
                // fields before acquiring short-lived signing credentials.
                let payload_hash = hash_body(req).await?;
                let region = region.resolve_checked(vaults).await?;
                let service = service.resolve_checked(vaults).await?;
                let mut validity = [None, None, None];
                let (access_key, secret_key, session_token) = match credentials {
                    AwsCredentialsSource::Fields {
                        access_key,
                        secret_key,
                        session_token,
                    } => {
                        let access = access_key.resolve_checked(vaults).await?;
                        let secret = secret_key.resolve_checked(vaults).await?;
                        let token = match session_token {
                            Some(token) => {
                                let token = token.resolve_checked(vaults).await?;
                                validity[2] = Some(token.validity);
                                Some(token.value)
                            }
                            None => None,
                        };
                        validity[0] = Some(access.validity);
                        validity[1] = Some(secret.validity);
                        (access.value, secret.value, token)
                    }
                    AwsCredentialsSource::Vault(location) => {
                        let bundle = vaults.get_checked(location).await?;
                        let data = &bundle.value;
                        let required = |key: &str| {
                            data.get(key)
                                .and_then(|v| v.as_str())
                                .map(str::to_owned)
                                .ok_or_else(|| {
                                    format!("Vault credential bundle missing string field {key}")
                                })
                        };
                        let token = match (data.get("session_token"), data.get("security_token")) {
                            (Some(_), Some(_)) => return Err("Vault credential bundle contains both session_token and security_token".into()),
                            (Some(value), None) | (None, Some(value)) if !value.is_null() => Some(value.as_str().ok_or("Vault credential bundle token must be a string")?.to_owned()),
                            _ => None,
                        };
                        let result = (required("access_key")?, required("secret_key")?, token);
                        validity[0] = Some(bundle.validity);
                        result
                    }
                };
                if !region.validity.valid()
                    || !service.validity.valid()
                    || validity.iter().flatten().any(|validity| !validity.valid())
                {
                    return Err("Vault credentials expired during resolution".into());
                }
                AwsSigner {
                    access_key,
                    secret_key,
                    session_token,
                    region: region.value,
                    service: service.value,
                }
                .sign_prepared(req, OffsetDateTime::now_utc(), payload_hash)
            }
        }
    }
}

async fn hash_body(req: &mut http::Request<BoxedBody>) -> Result<String, String> {
    let body = std::mem::replace(
        req.body_mut(),
        Full::new(Bytes::new())
            .map_err(|never| match never {})
            .boxed(),
    );
    let payload = body
        .collect()
        .await
        .map_err(|e| format!("reading body: {e}"))?
        .to_bytes();
    let hash = sha256_hex(&payload);
    *req.body_mut() = Full::new(payload).map_err(|never| match never {}).boxed();
    Ok(hash)
}

impl AwsSigner {
    /// Sign `req` in place: buffers the body to hash it, then sets
    /// `x-amz-date`, `x-amz-content-sha256`, optional session token and
    /// `Authorization`.
    pub async fn sign(&self, req: &mut http::Request<BoxedBody>) -> Result<(), String> {
        self.sign_at(req, OffsetDateTime::now_utc()).await
    }

    /// `now` is a parameter so tests can pin the timestamp.
    pub(crate) async fn sign_at(
        &self,
        req: &mut http::Request<BoxedBody>,
        now: OffsetDateTime,
    ) -> Result<(), String> {
        let payload_hash = hash_body(req).await?;
        self.sign_prepared(req, now, payload_hash)
    }

    fn sign_prepared(
        &self,
        req: &mut http::Request<BoxedBody>,
        now: OffsetDateTime,
        payload_hash: String,
    ) -> Result<(), String> {
        let amz_date = now
            .format(&format_description!(
                "[year][month][day]T[hour][minute][second]Z"
            ))
            .map_err(|e| e.to_string())?;
        let date = now
            .format(&format_description!("[year][month][day]"))
            .map_err(|e| e.to_string())?;

        let host = req
            .uri()
            .authority()
            .ok_or("request URI has no authority")?
            .to_string();

        // Canonical headers (sorted by name).
        let mut canonical = vec![
            ("host".to_string(), host.clone()),
            ("x-amz-content-sha256".to_string(), payload_hash.clone()),
            ("x-amz-date".to_string(), amz_date.clone()),
        ];
        if let Some(t) = &self.session_token {
            canonical.push(("x-amz-security-token".to_string(), t.clone()));
        }
        canonical.sort();
        let canonical_headers: String = canonical
            .iter()
            .map(|(k, v)| {
                format!(
                    "{}:{}\n",
                    k,
                    v.split_whitespace().collect::<Vec<_>>().join(" ")
                )
            })
            .collect();
        let signed_headers: String = canonical
            .iter()
            .map(|(k, _)| k.as_str())
            .collect::<Vec<_>>()
            .join(";");

        // Canonicalize and sort query names and values using AWS URI encoding.
        let canonical_query = canonical_query(req.uri().query())?;

        let canonical_request = format!(
            "{}\n{}\n{}\n{}\n{}\n{}",
            req.method(),
            req.uri().path(),
            canonical_query,
            canonical_headers,
            signed_headers,
            payload_hash,
        );

        let scope = format!("{date}/{}/{}/aws4_request", self.region, self.service);
        let string_to_sign = format!(
            "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
            sha256_hex(canonical_request.as_bytes()),
        );

        let k_date = hmac_sha256(
            format!("AWS4{}", self.secret_key).as_bytes(),
            date.as_bytes(),
        );
        let k_region = hmac_sha256(&k_date, self.region.as_bytes());
        let k_service = hmac_sha256(&k_region, self.service.as_bytes());
        let k_signing = hmac_sha256(&k_service, b"aws4_request");
        let signature = hex(&hmac_sha256(&k_signing, string_to_sign.as_bytes()));

        let authorization = format!(
            "AWS4-HMAC-SHA256 Credential={}/{}, SignedHeaders={}, Signature={}",
            self.access_key, scope, signed_headers, signature
        );

        let headers = req.headers_mut();
        headers.insert(
            "x-amz-date",
            HeaderValue::from_str(&amz_date).map_err(|e| e.to_string())?,
        );
        headers.insert(
            "x-amz-content-sha256",
            HeaderValue::from_str(&payload_hash).map_err(|e| e.to_string())?,
        );
        if let Some(t) = &self.session_token {
            headers.insert(
                "x-amz-security-token",
                HeaderValue::from_str(t).map_err(|e| e.to_string())?,
            );
        } else {
            headers.remove("x-amz-security-token");
        }
        headers.insert(
            http::header::AUTHORIZATION,
            HeaderValue::from_str(&authorization).map_err(|e| e.to_string())?,
        );
        Ok(())
    }
}
