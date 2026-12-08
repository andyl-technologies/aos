# The VM supplies AOS-built tools and the real packaged flight binary.
set -eu

# Headless VM init leaves loopback down; bring it up so Garage RPC/S3 clients
# can connect to 127.0.0.1. Enable TCP quickack on loopback routes so
# sequential HTTP/1.1 HEAD+GET object fetches through the local TLS proxy do
# not stall on Linux's 40 ms delayed-ACK timer.
"${CRUCIBLE_STORAGE_IP:-ip}" link set lo up
"${CRUCIBLE_STORAGE_IP:-ip}" addr add 127.0.0.1/8 dev lo 2>/dev/null || true
"${CRUCIBLE_STORAGE_IP:-ip}" route change table local local 127.0.0.0/8 dev lo proto kernel scope host src 127.0.0.1 quickack 1 2>/dev/null || true
"${CRUCIBLE_STORAGE_IP:-ip}" route change table local local 127.0.0.1 dev lo proto kernel scope host src 127.0.0.1 quickack 1 2>/dev/null || true

garage_root=/tmp/campaign-storage-garage
garage_config="$garage_root/garage.toml"
mkdir -p "$garage_root/meta" "$garage_root/data"
cat > "$garage_config" <<EOF
metadata_dir = "$garage_root/meta"
data_dir = "$garage_root/data"
db_engine = "sqlite"
replication_factor = 1
rpc_bind_addr = "127.0.0.1:3901"
rpc_public_addr = "127.0.0.1:3901"
rpc_secret = "1799bccfd7411eddcf9ebd316bc1f5287ad12a68094e1c6ac6abde7e6feae1ec"

[s3_api]
s3_region = "garage"
api_bind_addr = "127.0.0.1:3900"
root_domain = ".s3.garage.localhost"
EOF

"$CRUCIBLE_STORAGE_GARAGE" -c "$garage_config" server > "$garage_root/server.log" 2>&1 &
garage_pid=$!
tls_pid=
cleanup() {
    if [ -n "$tls_pid" ] && "$CRUCIBLE_STORAGE_KILL" -0 "$tls_pid" 2>/dev/null; then
        "$CRUCIBLE_STORAGE_KILL" "$tls_pid" 2>/dev/null || true
        wait "$tls_pid" 2>/dev/null || true
    fi
    if "$CRUCIBLE_STORAGE_KILL" -0 "$garage_pid" 2>/dev/null; then
        "$CRUCIBLE_STORAGE_KILL" -CONT "$garage_pid" 2>/dev/null || true
        "$CRUCIBLE_STORAGE_KILL" "$garage_pid" 2>/dev/null || true
        wait "$garage_pid" 2>/dev/null || true
    fi
    if [ -f "$garage_root/status.log" ]; then
        echo "--- garage status.log ---"
        cat "$garage_root/status.log"
    fi
    if [ -f "$garage_root/tls.log" ]; then
        echo "--- garage tls.log ---"
        cat "$garage_root/tls.log"
    fi
    echo "--- garage server.log (tail) ---"
    tail -n 200 "$garage_root/server.log" || true
}
trap cleanup EXIT HUP INT TERM

ready=false
for attempt in $(seq 1 60); do
    if "$CRUCIBLE_STORAGE_GARAGE" -c "$garage_config" status > "$garage_root/status.log" 2>&1; then
        ready=true
        break
    fi
    sleep 1
done
if [ "$ready" != true ]; then
    echo "Garage did not become ready within 60 seconds" >&2
    exit 1
fi
node_id=$("$CRUCIBLE_STORAGE_GARAGE" -c "$garage_config" node id -q | cut -d@ -f1)
test -n "$node_id"
"$CRUCIBLE_STORAGE_GARAGE" -c "$garage_config" layout assign -z dc1 -c 1G "$node_id"
"$CRUCIBLE_STORAGE_GARAGE" -c "$garage_config" layout apply --version 1
"$CRUCIBLE_STORAGE_GARAGE" -c "$garage_config" key create crucible-recovery > "$garage_root/key.out"
export AWS_ACCESS_KEY_ID=$(awk -F': *' '/Key ID/ {print $2}' "$garage_root/key.out" | tr -d ' ')
export AWS_SECRET_ACCESS_KEY=$(awk -F': *' '/Secret key/ {print $2}' "$garage_root/key.out" | tr -d ' ')
test -n "$AWS_ACCESS_KEY_ID"
test -n "$AWS_SECRET_ACCESS_KEY"
"$CRUCIBLE_STORAGE_GARAGE" -c "$garage_config" bucket create crucible-recovery
"$CRUCIBLE_STORAGE_GARAGE" -c "$garage_config" bucket allow --read --write --owner \
    crucible-recovery --key crucible-recovery

# Expose Garage over an authenticated local HTTPS origin so the strict S3
# repository-store validator admits the endpoint.
"${CRUCIBLE_STORAGE_OPENSSL:-openssl}" req -x509 -newkey rsa:2048 -nodes -days 1 \
    -keyout "$garage_root/garage-ca.key" -out "$garage_root/garage-ca.crt" \
    -subj /CN=Garage-local-test-CA \
    -addext 'basicConstraints=critical,CA:TRUE' \
    > "$garage_root/tls-create.log" 2>&1
"${CRUCIBLE_STORAGE_OPENSSL:-openssl}" req -newkey rsa:2048 -nodes \
    -keyout "$garage_root/garage-tls.key" -out "$garage_root/garage-tls.csr" \
    -subj /CN=localhost >> "$garage_root/tls-create.log" 2>&1
printf '%s\n' \
    'basicConstraints=critical,CA:FALSE' \
    'subjectAltName=IP:127.0.0.1' \
    'extendedKeyUsage=serverAuth' > "$garage_root/garage-tls.ext"
"${CRUCIBLE_STORAGE_OPENSSL:-openssl}" x509 -req -in "$garage_root/garage-tls.csr" \
    -CA "$garage_root/garage-ca.crt" -CAkey "$garage_root/garage-ca.key" \
    -CAcreateserial -days 1 -extfile "$garage_root/garage-tls.ext" \
    -out "$garage_root/garage-tls.crt" \
    >> "$garage_root/tls-create.log" 2>&1
cat "$garage_root/garage-tls.key" "$garage_root/garage-tls.crt" \
    > "$garage_root/garage-tls.pem"
"${CRUCIBLE_STORAGE_SOCAT:-socat}" \
    "OPENSSL-LISTEN:3902,reuseaddr,fork,nodelay,cert=$garage_root/garage-tls.pem,verify=0" \
    TCP:127.0.0.1:3900,nodelay > "$garage_root/tls.log" 2>&1 &
tls_pid=$!

tls_ready=false
for attempt in $(seq 1 30); do
    if "${CRUCIBLE_STORAGE_OPENSSL:-openssl}" s_client -connect 127.0.0.1:3902 \
        -verify_ip 127.0.0.1 \
        -CAfile "$garage_root/garage-ca.crt" -verify_return_error \
        < /dev/null > "$garage_root/tls-verify.log" 2>&1; then
        tls_ready=true
        break
    fi
    sleep 1
done
if [ "$tls_ready" != true ]; then
    echo "Garage TLS proxy did not become ready within 30 seconds" >&2
    cat "$garage_root/tls-verify.log" >&2 || true
    exit 1
fi
grep -Fq 'Verify return code: 0 (ok)' "$garage_root/tls-verify.log"

export AWS_REGION=garage
export AWS_EC2_METADATA_DISABLED=true
export SSL_CERT_FILE="$garage_root/garage-ca.crt"
export CRUCIBLE_S3_TEST_ENDPOINT=https://127.0.0.1:3902
export CRUCIBLE_S3_TEST_BUCKET=crucible-recovery
export CRUCIBLE_S3_TEST_PREFIX=packaged-paused-recovery
export CRUCIBLE_S3_TEST_GARAGE_PID="$garage_pid"
export CRUCIBLE_S3_TEST_KILL="$CRUCIBLE_STORAGE_KILL"

selector=packaged::guest_choice::storage_recovery::public_exact_paused_guest_recovers_from_s3_outage_and_expired_credentials
"$CRUCIBLE_STORAGE_FLIGHT" --ignored --list > "$garage_root/tests.log"
grep -Fqx "$selector: test" "$garage_root/tests.log"
"$CRUCIBLE_STORAGE_FLIGHT" --ignored --exact "$selector" --nocapture \
    > "$CRUCIBLE_STORAGE_FLIGHT_LOG" 2>&1
cat "$CRUCIBLE_STORAGE_FLIGHT_LOG"
