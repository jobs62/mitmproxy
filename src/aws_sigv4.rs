//! AWS Signature Version 4 signing (no AWS SDK; aws-lc-rs for HMAC/SHA256).

use aws_lc_rs::digest;
use aws_lc_rs::hmac;
use bytes::Bytes;
use http::HeaderValue;
use http_body_util::{BodyExt, Full};
use time::macros::format_description;
use time::OffsetDateTime;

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

#[derive(Debug)]
pub struct AwsSigner {
    pub access_key: String,
    pub secret_key: String,
    pub region: String,
    pub service: String,
    pub session_token: Option<String>,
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
        // Buffer the body; SigV4 needs its hash. Intercepted API calls are
        // small, so this is acceptable — note it in docs if that changes.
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
        let payload_hash = sha256_hex(&payload);
        *req.body_mut() = Full::new(payload).map_err(|never| match never {}).boxed();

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

        // Canonical query string: sorted, already-encoded params.
        let mut params: Vec<&str> = req
            .uri()
            .query()
            .map(|q| q.split('&').filter(|p| !p.is_empty()).collect())
            .unwrap_or_default();
        params.sort_unstable();
        let canonical_query = params.join("&");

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
        }
        headers.insert(
            http::header::AUTHORIZATION,
            HeaderValue::from_str(&authorization).map_err(|e| e.to_string())?,
        );
        Ok(())
    }
}
