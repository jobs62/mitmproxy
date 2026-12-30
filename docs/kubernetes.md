# Run mitmproxy on Kubernetes

The [example manifests](../examples/kubernetes) deploy a forward proxy behind a
`ClusterIP` Service on port 3000. The example permits the exact HTTPS origin
`example.com:443`, adds an `X-Mitmproxy-Example: kubernetes` request header, and
blocks unmatched destinations. It does not authenticate clients. Do not expose it with
an Ingress, NodePort, or LoadBalancer; use a NetworkPolicy to restrict which Pods
can reach an instance outside a disposable cluster.
The proxy is not an egress firewall or a security boundary for clients that can
use it. Use narrowly scoped credentials and enforce egress separately.

## Load the image

From the repository root, with Nix, Docker, [kind](https://kind.sigs.k8s.io/),
`kubectl`, OpenSSL, and curl installed:

```sh
kind create cluster --name mitmproxy
kubectl config use-context kind-mitmproxy
nix build .#docker
docker load < result
kind load docker-image mitmproxy:latest --name mitmproxy
```

For an existing cluster, select its context instead. In
`examples/kubernetes/kustomization.yaml`, add the following image override,
using a published release tag or your own registry image instead of `VERSION`:

```yaml
images:
  - name: mitmproxy
    newName: ghcr.io/jobs62/mitmproxy
    newTag: VERSION
```

## Deploy with a dedicated CA

Create a new CA for this deployment and store its certificate and private key in
a Secret. The proxy mounts both files read-only, so replacing a Pod does not
change the CA trusted by clients. Use a dedicated interception CA, not an existing
organization root. Limit access to the Secret; only distribute `ca.pem` to clients.

```sh
ca_dir=$(mktemp -d)
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
  -nodes -sha256 -days 365 -subj '/CN=mitmproxy Kubernetes CA' \
  -addext 'basicConstraints=critical,CA:TRUE' \
  -addext 'keyUsage=critical,keyCertSign,cRLSign' \
  -keyout "$ca_dir/ca-key.pem" -out "$ca_dir/ca.pem"

kubectl create namespace mitmproxy
kubectl -n mitmproxy create secret generic mitmproxy-ca \
  --from-file="ca.pem=$ca_dir/ca.pem" \
  --from-file="ca-key.pem=$ca_dir/ca-key.pem"
kubectl -n mitmproxy apply -k examples/kubernetes
kubectl -n mitmproxy rollout status deployment/mitmproxy --timeout=120s
```

## Connect a client

For a local check, run `kubectl -n mitmproxy port-forward service/mitmproxy 3000:3000`
in another terminal. In the shell where `ca_dir` is set:

```sh
curl --noproxy '' --proxy http://127.0.0.1:3000 \
  --cacert "$ca_dir/ca.pem" https://example.com/
```

From inside the cluster, use `http://mitmproxy.mitmproxy.svc:3000` as the proxy
URL (also for HTTPS destinations). For example, copy only the public certificate
into the client's namespace as a ConfigMap:

```sh
kubectl -n YOUR_CLIENT_NAMESPACE create configmap mitmproxy-trust \
  --from-file="ca.pem=$ca_dir/ca.pem"
```

Mount that ConfigMap in the client Pod at `/etc/mitmproxy/trust` and configure the
client to use the CA for proxied HTTPS. For curl:

```sh
curl --noproxy '' --proxy http://mitmproxy.mitmproxy.svc:3000 \
  --cacert /etc/mitmproxy/trust/ca.pem https://example.com/
```

## Update and remove

- To change policy, edit `examples/kubernetes/config.yaml` (see the
  [configuration reference](configuration.md)) and reapply the Kustomization.
  The generated ConfigMap name changes, triggering a Deployment rollout.
- To rotate the CA, distribute the new public certificate before updating the
  Secret, then run `kubectl -n mitmproxy rollout restart deployment/mitmproxy`.
  Keep both CA certificates trusted by clients until the rollout finishes.
- To remove the example, delete the `mitmproxy` namespace and any client trust
  ConfigMaps you created. Remove the CA from client trust and remove or securely
  store the local CA files. If you created a kind cluster for the example, delete
  it with `kind delete cluster --name mitmproxy`.

## End-to-end test

After loading the image into a kind cluster as above, run:

```sh
bash tests/kubernetes/e2e.sh kind-mitmproxy
```

The test creates and cleans up its own namespace. It verifies HTTPS forwarding,
header rewrites, plaintext rejection, certificate trust, and policy rejection
without a public origin.
