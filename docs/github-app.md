# GitHub App token injection

Injects a real GitHub App **installation access token** where clients send a
placeholder. The proxy forges the app JWT (RS256), exchanges it for the
installation token at `POST /app/installations/{id}/access_tokens`, and caches
the token until 60 seconds before `expires_at`.

## Setup

1. GitHub → Settings → Developer settings → GitHub Apps → your app:
   - note the **App ID**
   - generate a **private key** (RSA PKCS#1 PEM download; PKCS#8 also works)
2. Install the app on the target org/repo; the installation ID is in the URL:
   `https://github.com/organizations/<org>/settings/installations/<installation_id>`
3. Configure:

```yaml
fallback: block
helpers:
  github_apps:
    ci:                                  # name used in templates
      app_id: 123456
      installation_id: 87654321
      private_key_file: ci-app.pem       # relative to the config file
      # private_key: |                   # or inline; preserve PEM line breaks
      #   -----BEGIN RSA PRIVATE KEY-----
      #   ...
      #   -----END RSA PRIVATE KEY-----

policies:
  - match:
      host: api.github.com
      headers:
        Authorization: {token: placeholder}
    action:
      modify:
        Authorization: {token: "${github_app:ci}"}
```

## Usage

Clients send the placeholder; the proxy swaps in the live token:

```sh
curl -x http://127.0.0.1:3000 --cacert ca.pem \
  -H "Authorization: Bearer placeholder" \
  https://api.github.com/installation/repositories
```

Only requests with a single Bearer `Authorization` header whose token is
`placeholder` are rewritten. Other requests are blocked unless another policy
permits them or the fallback is `passthrough`. The rule matches only the exact
HTTPS host on port 443 by default, not its subdomains. See the [header matcher
reference](configuration.md#header-matching-and-authentication) for the scalar
matcher issue on this branch.

## Notes

- The JWT is signed locally (aws-lc-rs), valid 10 minutes (`iat −60s`).
- Token fetch uses the same webpki root store as upstream TLS.
- Fetch failures surface as `502 Bad Gateway` and are logged; the cache is only
  updated on success.
- The private key file is read once at startup; `chmod 600` it like any secret.
