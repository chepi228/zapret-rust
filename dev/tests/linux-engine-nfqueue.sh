#!/bin/sh
set -eu

if [ "$#" -ne 1 ]; then
    printf '%s\n' 'Usage: sudo sh dev/tests/linux-engine-nfqueue.sh /path/to/zapret-rust' >&2
    exit 2
fi

engine=$(realpath -- "$1")
test -x "$engine"
for command in curl ip nft openssl python3 timeout unshare; do
    command -v "$command" >/dev/null
done

# Everything that needs CAP_NET_ADMIN runs after unshare succeeds.
timeout --foreground 45 unshare --net -- /bin/sh -s -- "$engine" <<'NAMESPACE'
set -eu
engine=$1
trial=$(mktemp -d)
server=
worker=
cleanup() {
    for pid in "$worker" "$server"; do
        if [ -n "$pid" ]; then
            kill "$pid" 2>/dev/null || true
            wait "$pid" 2>/dev/null || true
        fi
    done
    rm -rf -- "$trial"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

ip link set lo up
nft -f - <<'NFT'
table inet zapret_rust_test {
    chain output {
        type filter hook output priority mangle; policy accept;
        meta mark & 0x20000000 != 0 counter accept
        oifname "lo" tcp dport { 37851, 37852, 37853 } queue num 201 bypass
    }
}
NFT
cat > "$trial/check.lua" <<'LUA'
assert(type(multisplit) == "function" and type(multidisorder) == "function")
assert(os == nil and io == nil and package == nil and loadfile == nil)

function review(ctx, desync)
    if desync.l7payload == "http_req" and desync.dis.tcp.th_dport == 37853 then
        local payload, changed = string.gsub(desync.dis.payload,
            "X%-Zapret%-Test: previous", "X-Zapret-Test: modified", 1)
        if changed == 1 then
            desync.dis.payload = payload
            return VERDICT_MODIFY
        end
    elseif desync.l7payload == "tls_client_hello" or desync.l7payload == "http_req" then
        if desync.dst == "::1" then
            return multidisorder(ctx, desync)
        end
        return multisplit(ctx, desync)
    end
    return VERDICT_PASS
end
LUA

openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost \
    -addext subjectAltName=DNS:localhost,IP:127.0.0.1,IP:::1 \
    -keyout "$trial/key.pem" -out "$trial/cert.pem" >"$trial/openssl.log" 2>&1

python3 -u - "$trial" >"$trial/server.log" 2>&1 <<'PYTHON' &
import http.server
import pathlib
import socket
import ssl
import sys
import threading

trial = pathlib.Path(sys.argv[1])

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = (self.headers.get("X-Zapret-Test") or "request received").encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

class IPv6Server(http.server.ThreadingHTTPServer):
    address_family = socket.AF_INET6

tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
tls.load_cert_chain(trial / "cert.pem", trial / "key.pem")
servers = [
    http.server.ThreadingHTTPServer(("127.0.0.1", 37851), Handler),
    http.server.ThreadingHTTPServer(("127.0.0.1", 37853), Handler),
    http.server.ThreadingHTTPServer(("127.0.0.1", 37852), Handler),
    IPv6Server(("::1", 37852), Handler),
]
for server in servers[2:]:
    server.socket = tls.wrap_socket(server.socket, server_side=True)
for server in servers:
    threading.Thread(target=server.serve_forever, daemon=True).start()
(trial / "server.ready").touch()
threading.Event().wait()
PYTHON
server=$!

"$engine" --config-dir "$trial/config" --json engine --qnum 201 \
    --lua-init "$trial/check.lua" --lua-desync review:pos=1,midsld,3 \
    >"$trial/engine.json" 2>"$trial/engine.log" &
worker=$!
for attempt in $(seq 1 50); do
    if ! kill -0 "$worker" "$server" 2>/dev/null; then
        cat "$trial/engine.log" "$trial/server.log" >&2
        exit 1
    fi
    if [ -f "$trial/server.ready" ] && grep -q 'NFQUEUE 201 · Lua review' "$trial/engine.log"; then
        break
    fi
    sleep 0.1
done
test -f "$trial/server.ready"
grep -q 'NFQUEUE 201 · Lua review' "$trial/engine.log"

request() {
    curl --fail --silent --show-error --noproxy '*' --http1.1 --max-time 5 "$@"
}
test "$(request 'http://127.0.0.1:37851/')" = 'request received'
test "$(request -H 'X-Zapret-Test: previous' 'http://127.0.0.1:37853/')" = modified
test "$(request --cacert "$trial/cert.pem" --resolve 'localhost:37852:127.0.0.1' 'https://localhost:37852/')" = 'request received'
test "$(request --cacert "$trial/cert.pem" --resolve 'localhost:37852:[::1]' 'https://localhost:37852/')" = 'request received'

kill -TERM "$worker"
wait "$worker"
worker=
cat "$trial/engine.log" "$trial/engine.json"
python3 - "$trial/engine.json" <<'PYTHON'
import json
import sys

with open(sys.argv[1]) as source:
    stats = json.load(source)
assert stats["received"] > 0 and stats["lua_calls"] > 0, stats
assert stats["split_packets"] >= 3 and stats["segments_sent"] >= 2 * stats["split_packets"], stats
assert stats["modified"] == 1 and stats["dropped"] == 0, stats
assert stats["lua_errors"] == 0 and stats["send_errors"] == 0, stats
PYTHON
nft list chain inet zapret_rust_test output
printf '%s\n' 'PASS Linux NFQUEUE, Lua payload rewrite, IPv4 HTTP and IPv4/IPv6 TLS'
NAMESPACE
