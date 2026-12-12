# Shared `aos serve` and mock Nix SQLite store helpers for cache and RPC VM tests.
# Embedded by tests/vm/apm/cache.nix and tests/vm/apm/rpc.nix after tool path exports.

init_mock_nix_db() {
  root="$1"
  mkdir -p "$root/var/nix/db" "$root/store" "$root/meta"

  "$SQLITE_BIN" "$root/var/nix/db/db.sqlite" << 'SQL'
CREATE TABLE IF NOT EXISTS ValidPaths (
  id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
  path TEXT UNIQUE NOT NULL,
  hash TEXT NOT NULL,
  registrationTime INTEGER NOT NULL,
  deriver TEXT,
  narSize INTEGER,
  ultimate INTEGER,
  sigs TEXT,
  ca TEXT
);
CREATE TABLE IF NOT EXISTS Refs (
  referrer INTEGER NOT NULL,
  reference INTEGER NOT NULL,
  PRIMARY KEY (referrer, reference),
  FOREIGN KEY (referrer) REFERENCES ValidPaths(id) ON DELETE CASCADE,
  FOREIGN KEY (reference) REFERENCES ValidPaths(id) ON DELETE CASCADE
);
PRAGMA journal_mode=WAL;
SQL
  chmod 666 "$root/var/nix/db/db.sqlite"
  chmod 777 "$root/var/nix/db"
}

register_ca_store_path() {
  store_path="$1"
  root="$2"
  store_dir="${3:-$root/store}"
  nar_tmp=$(mktemp)
  NIX_STORE_DIR="$store_dir" NIX_STATE_DIR="$root/var/nix" \
    "$NIX_STORE_BIN" --dump "$store_path" > "$nar_tmp"
  nar_hash=$("$SHA256SUM_BIN" "$nar_tmp" | "$CUT_BIN" -d' ' -f1)
  nar_size=$("$STAT_BIN" -c%s "$nar_tmp")
  rm -f "$nar_tmp"
  "$SQLITE_BIN" "$root/var/nix/db/db.sqlite" \
    "INSERT INTO ValidPaths (path, hash, registrationTime, narSize, ultimate, sigs, ca) VALUES ('$store_path', 'sha256:$nar_hash', 1000000, $nar_size, 1, NULL, 'fixed:r:sha256:$nar_hash');"
}

register_store_reference() {
  referrer="$1"
  reference="$2"
  root="$3"
  "$SQLITE_BIN" "$root/var/nix/db/db.sqlite" \
    "INSERT OR IGNORE INTO Refs (referrer, reference)
     SELECT referrer.id, reference.id FROM ValidPaths referrer, ValidPaths reference
     WHERE referrer.path = '$referrer' AND reference.path = '$reference';"
}

promote_view_path() {
  root="$1"
  view="$2"
  namespace="$3"
  store_path="$4"
  store_basename="${store_path##*/}"
  store_hash="${store_basename%%-*}"
  mkdir -p "$root/gcroots/$view/$namespace"
  ln -sfn "$store_path" "$root/gcroots/$view/$namespace/$store_hash"
}

setup_aos_server_preamble() {
  "$IPROUTE2_BIN" link set lo up || true
  "$IPROUTE2_BIN" addr add 127.0.0.1/8 dev lo 2>/dev/null || true

  echo "==> Setting up test environment"
  export AOS_ROOT=/tmp/aos
  mkdir -p /tmp/run/aos

  echo "==> Creating mock Nix store DB"
  init_mock_nix_db "$AOS_ROOT"
  echo "==> Test environment ready"
}

write_aos_server_config() {
  local extra_view_config="${1:-}"
  {
    "$CAT_BIN" << 'CFGEOF'
listen = "127.0.0.1:15000"

[[views]]
name = "default"
anonymous_read = true
CFGEOF
    if [ -n "$extra_view_config" ]; then
      printf '%s\n' "$extra_view_config"
    fi
    "$CAT_BIN" << 'CFGEOF'

[bootstrap]
socket = "/tmp/run/aos/bootstrap.sock"
socket_group = "root"
CFGEOF
  } > /tmp/aos-config.toml
}

start_aos_server() {
  AOS_ROOT="${SERVER_AOS_ROOT:-$AOS_ROOT}" "$AOS_BIN" serve --config /tmp/aos-config.toml &
  SERVER_PID=$!
  for _i in 1 2 3 4 5 6 7 8 9 10; do
    HTTP_CODE=$("$CURL_BIN" -s -o /dev/null -w '%{http_code}' \
      http://127.0.0.1:15000/default/nix-cache-info 2>/dev/null) || true
    if [ "$HTTP_CODE" = "200" ]; then break; fi
    sleep 1
  done
  if [ "$HTTP_CODE" != "200" ]; then
    echo "FAIL: server not responding (HTTP $HTTP_CODE)"
    exit 1
  fi
  echo "==> Server is up"
}

get_aos_auth_token() {
  RESPONSE=$(echo '{"action":"create","views":["default"],"permissions":["read","build","gc"]}' | \
    "$SOCAT_BIN" - UNIX-CONNECT:/tmp/run/aos/bootstrap.sock)
  PROV_TOKEN=$(echo "$RESPONSE" | "$JQ_BIN" -r '.data.token // empty')
  test -n "$PROV_TOKEN" || { echo "FAIL: no provisioning token"; exit 1; }

  JWT_RESPONSE=$("$CURL_BIN" -s \
    -X POST -H "Authorization: Bearer $PROV_TOKEN" \
    -H "Content-Type: application/x-www-form-urlencoded" \
    -d "grant_type=client_credentials" \
    http://127.0.0.1:15000/oauth2/token)
  ACCESS_TOKEN=$(echo "$JWT_RESPONSE" | "$JQ_BIN" -r '.access_token // empty')
  test -n "$ACCESS_TOKEN" || { echo "FAIL: no access token"; exit 1; }
  echo "==> Authenticated"
}

stop_aos_server() {
  kill "$SERVER_PID" 2>/dev/null || true
  wait "$SERVER_PID" 2>/dev/null || true
}
