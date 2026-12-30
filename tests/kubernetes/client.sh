set -eu

printf '%s\n' "$PROXY_CA" > /tmp/proxy-ca.pem

# Deployment readiness can precede ClusterIP route programming. Wait for
# both Services before asserting proxy responses.
for endpoint in http://mitmproxy:3000/ http://origin:8080/; do
    curl --noproxy '*' --silent --show-error --max-time 2 --retry 4 \
        --retry-all-errors --retry-max-time 15 --output /dev/null "$endpoint"
done

request() {
    curl --noproxy '' --proxy http://mitmproxy:3000 --silent --show-error --max-time 10 "$@"
}

assert_equal() {
    if [ "$2" != "$3" ]; then
        printf '%s: expected %s, got %s\n' "$1" "$2" "$3" >&2
        exit 1
    fi
}

url=https://origin:8443/
if ! body=$(request --fail-with-body --cacert /tmp/proxy-ca.pem "$url"); then
    printf '%s forwarding failed: %s\n' "$url" "$body" >&2
    exit 1
fi
assert_equal "$url response" rewritten-by-mitmproxy "$body"

code=$(request --output /dev/null --write-out '%{http_code}' http://origin:8080/)
assert_equal 'plaintext credential rule status' 403 "$code"

status=0
request --no-show-error --output /dev/null https://origin:8443/ || status=$?
assert_equal 'HTTPS without the proxy CA (curl exit code)' 60 "$status"

code=$(request --output /dev/null --write-out '%{http_code}' http://blocked.invalid/)
assert_equal 'blocked HTTP status' 403 "$code"

status=0
code=$(request --no-show-error --output /dev/null --write-out '%{http_connect}' https://blocked.invalid/) || status=$?
assert_equal 'blocked HTTPS (curl exit code)' 56 "$status"
assert_equal 'blocked HTTPS CONNECT status' 403 "$code"

printf 'HTTPS forwarding, plaintext rejection, CA trust, and policy rejection passed\n'
