#!/usr/bin/env bash
set -euo pipefail

if [[ $# != 1 || -z $1 ]]; then
    printf 'Usage: bash %s KUBE_CONTEXT\n' "$0" >&2
    exit 2
fi

fixtures=$(cd -- "$(dirname -- "$0")" && pwd)
context=(kubectl --context "$1")
umask 077
certs=$(mktemp -d)
namespace=

cleanup() {
    local status=$?
    if [[ -n $namespace ]]; then
        if (( status != 0 )); then
            "${kube[@]}" --request-timeout=10s get deployments,pods,services -o wide || true
            "${kube[@]}" --request-timeout=10s logs deployment/mitmproxy || true
            "${kube[@]}" --request-timeout=10s logs deployment/origin || true
        fi
        "${context[@]}" --request-timeout=10s delete namespace "$namespace" --wait=false || status=1
    fi
    rm -rf -- "$certs"
    exit "$status"
}
trap cleanup EXIT

make_ca() {
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
        -nodes -sha256 -days 2 -subj "/CN=$1 test CA" \
        -addext 'basicConstraints=critical,CA:TRUE' \
        -addext 'keyUsage=critical,keyCertSign,cRLSign' \
        -keyout "$certs/$1-key.pem" -out "$certs/$1.pem"
}
make_ca proxy-ca
make_ca origin-ca
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj '/CN=origin' \
    -keyout "$certs/tls.key" -out "$certs/origin.csr"
openssl x509 -req -in "$certs/origin.csr" -CA "$certs/origin-ca.pem" -CAkey "$certs/origin-ca-key.pem" \
    -set_serial 1 -days 2 -sha256 -out "$certs/tls.crt" \
    -extfile <(printf '%s\n' 'basicConstraints=critical,CA:FALSE' 'extendedKeyUsage=serverAuth' 'subjectAltName=DNS:origin')

namespace=$("${context[@]}" create -f - -o jsonpath='{.metadata.name}' <<'YAML'
apiVersion: v1
kind: Namespace
metadata:
  generateName: mitmproxy-e2e-
YAML
)
kube=("${context[@]}" -n "$namespace")

"${kube[@]}" create secret generic mitmproxy-ca \
    --from-file="ca.pem=$certs/proxy-ca.pem" \
    --from-file="ca-key.pem=$certs/proxy-ca-key.pem" \
    --from-file="origin-ca.pem=$certs/origin-ca.pem"
"${kube[@]}" create secret tls origin-tls --cert="$certs/tls.crt" --key="$certs/tls.key"
"${kube[@]}" apply -k "$fixtures"
"${kube[@]}" rollout status deployment/origin --timeout=120s
"${kube[@]}" rollout status deployment/mitmproxy --timeout=120s

# Exercise ClusterIP routing and DNS from a client Pod, not a port-forward.
"${kube[@]}" run client --image=curlimages/curl:8.12.1 --restart=Never --attach --rm \
    --pod-running-timeout=120s --env="PROXY_CA=$(<"$certs/proxy-ca.pem")" \
    --command -- sh -c "$(<"$fixtures/client.sh")"
