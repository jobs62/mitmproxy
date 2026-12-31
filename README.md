> FULLY VIBECODED dont trust it with shit

# mitmproxy-rs

An HTTP/HTTPS intercepting forward proxy written in Rust (hyper, tokio, rustls, rcgen).
It decrypts TLS traffic (after you trust its CA), applies policies — block or modify
headers — and forwards upstream. Built-in helpers can inject GitHub App installation
tokens and AWS Signature Version 4.

## Features

- Plain HTTP forwarding and HTTPS interception via `CONNECT` + per-host forged certificates
- Policy engine: block host suffixes; modify or sign only for an exact HTTPS host and port, optionally matching headers, methods and paths
- Header matching and rewriting for Basic and Bearer credentials, with GitHub App token templates
- **GitHub App helper**: forges the app JWT (RS256), fetches the installation access token, caches it until expiry
- **AWS SigV4 helper**: signs requests in place, no AWS SDK (aws-lc-rs HMAC/SHA256)
- **Vault/OpenBao helper**: supplies rotating credentials to AWS and GitHub helpers
- Persistent CA (`ca.pem` / `ca-key.pem`), YAML configuration
- Docker image via Nix flake

## Quick start

```sh
nix develop          # toolchain + curl + python3
cargo run            # writes config.yaml + ca.pem on first run
```

After configuring a matching policy, trust the CA in the client and proxy through it:

```sh
# one-off
curl -x http://127.0.0.1:3000 --cacert ca.pem https://example.com/

# Prefer a dedicated client trust store; the CA can impersonate any TLS host.
```

Config path is the first argument (default `config.yaml`):

```sh
mitmproxy /path/to/config.yaml
```

## Minimal config

```yaml
listen: 127.0.0.1:3000
fallback: block

helpers:
  github_apps:
    myapp:
      app_id: 123456
      installation_id: 9876543
      private_key_file: myapp.pem

policies:
  - match:
      host: ads.example.com        # exact host or any subdomain
    action:
      block: true

  - match:
      host: api.github.com
      headers:
        Authorization: {token: placeholder}
    action:
      modify:
        Authorization: {token: "${github_app:myapp}"}
```

Full schema and examples: [docs/configuration.md](docs/configuration.md),
[docs/github-app.md](docs/github-app.md), [docs/aws-sigv4.md](docs/aws-sigv4.md),
and [docs/vault.md](docs/vault.md).

## Docker

```sh
nix build .#docker
docker load < result          # image: mitmproxy:latest
docker run -p 3000:3000 -v $PWD/data:/data mitmproxy:latest
```

The container listens on `0.0.0.0` if you set `listen: 0.0.0.0:3000` in `/data/config.yaml`;
CA files and config live in the `/data` volume.

## Kubernetes

Deploy the proxy with the [Kubernetes manifests](examples/kubernetes) and a
dedicated interception CA. See the [Kubernetes guide](docs/kubernetes.md) for
cluster setup, client trust, and the end-to-end test.

## How interception works

1. Client sends `CONNECT host:443`; the proxy answers `200 OK`.
2. Proxy forges a leaf certificate for `host` signed by its CA and completes the TLS handshake with the client.
3. Decrypted requests are matched against policies, possibly rewritten, then sent to the real origin over a fresh TLS connection (verified against webpki roots).

Policies with header, method, or path conditions are evaluated after decryption.
Unconditional host blocks are enforced at `CONNECT` time. The default fallback is
`block`. With `passthrough`, unmatched traffic is forwarded without modification.
Modify and signing rules still require HTTPS and an exact host and port.

**Security warning:** on this branch, a scalar header matcher other than `"*"`
matches any single value, not just the configured value. Use the structured
Basic or Bearer matchers where applicable; see the [configuration reference](docs/configuration.md).

The proxy is not an isolation or egress boundary. Any client that can reach it can
use permitted operations. Protect its CA key and credentials, restrict access, use
least-privilege short-lived credentials, and enforce network egress separately.

## Limits

- HTTP/1.1 and HTTP/2; WebSocket upgrades use HTTP/1.1
- One fresh upstream connection per request (no pooling)
- SigV4 buffers the request body to hash it — fine for API calls, not for large uploads

## Development

```sh
nix develop
cargo build
cargo test     # includes a JWT signature verification test
```
