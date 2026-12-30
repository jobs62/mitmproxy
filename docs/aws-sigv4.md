# AWS Signature Version 4

Signs matching requests in place — no AWS SDK involved (HMAC-SHA256 via
aws-lc-rs). Lets dumb HTTP clients call SigV4-protected endpoints (API Gateway
IAM auth, Lambda URLs, S3, …) through the proxy.

## Setup

```yaml
fallback: block
helpers:
  aws_sigv4:
    prod:                              # name used in the policy action
      access_key: AKIAIOSFODNN7EXAMPLE
      secret_key: wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
      region: eu-west-1
      service: execute-api             # iam, s3, lambda, …
      # session_token: FQoGZXIvYX...   # optional, for STS credentials

policies:
  - match:
      host: abc123.execute-api.eu-west-1.amazonaws.com
    action:
      aws_sigv4: prod
```

## Usage

```sh
curl -x http://127.0.0.1:3000 --cacert ca.pem \
  https://abc123.execute-api.eu-west-1.amazonaws.com/prod/items
```

The proxy sets `x-amz-date`, `x-amz-content-sha256` (and
`x-amz-security-token` for session credentials), then computes and sets
`Authorization: AWS4-HMAC-SHA256 Credential=…, SignedHeaders=…, Signature=…`.

Signed headers are `host`, `x-amz-date`, `x-amz-content-sha256` (plus the
session token header when present). The canonical query string is sorted, so
parameter order does not matter.

## Notes

- The request **body is buffered** to compute its SHA-256. Fine for API calls;
  avoid routing large uploads (S3 objects) through a signing policy.
- Literal credentials are read from the config at startup. Vault/OpenBao-backed
  credentials can be refreshed without restarting; see [Vault and OpenBao](vault.md).
- A wrong `service` or `region` yields a valid signature for the *wrong*
  scope — AWS answers `403 SignatureDoesNotMatch`. Both must match the target
  endpoint.
