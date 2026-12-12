# HTTP cache push and query VM test body.
# Embedded by tests/vm/apm/cache.nix after _aos-serve-helpers.bash.

run_cache_push_http() {
  setup_aos_server_preamble
  CLIENT_STATE_ROOT=/tmp/aos-http-client-state
  SERVER_AOS_ROOT=/tmp/aos-http-server
  init_mock_nix_db "$CLIENT_STATE_ROOT"
  init_mock_nix_db "$SERVER_AOS_ROOT"
  write_aos_server_config
  start_aos_server
  get_aos_auth_token

  FAIL=0

  # Register a test path in the store
  TEST_STORE_HASH="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
  TEST_STORE_BASENAME="$TEST_STORE_HASH-http-test-1.0"
  TEST_STORE_PATH="$SERVER_AOS_ROOT/store/$TEST_STORE_BASENAME"
  SERVER_STORE_PATH="$SERVER_AOS_ROOT/store/$TEST_STORE_BASENAME"
  mkdir -p "$TEST_STORE_PATH/bin"
  echo '#!/bin/sh' > "$TEST_STORE_PATH/bin/http-test"
  echo 'echo "http cache test executed"' >> "$TEST_STORE_PATH/bin/http-test"
  chmod +x "$TEST_STORE_PATH/bin/http-test"
  register_ca_store_path "$TEST_STORE_PATH" "$CLIENT_STATE_ROOT" "$SERVER_AOS_ROOT/store"

  echo "==> Test: server reports hash missing before upload"
  QM_BEFORE=$("$CURL_BIN" -s \
    -X POST -H "Authorization: Bearer $ACCESS_TOKEN" \
    -H "Content-Type: application/json" \
    -d "{\"paths\":[\"$TEST_STORE_HASH\"]}" \
    http://127.0.0.1:15000/default/query-missing)
  echo "query-missing before: $QM_BEFORE"
  echo "$QM_BEFORE" | "$JQ_BIN" -e --arg hash "$TEST_STORE_HASH" \
    '.missing == [$hash]' >/dev/null || \
    { echo "FAIL: server did not report hash missing before upload"; FAIL=1; }

  echo "==> Test: push to HTTP cache server"
  if ! AOS_ROOT="$SERVER_AOS_ROOT" \
    AOS_NIX_STORE_DIR="$SERVER_AOS_ROOT/store" \
    AOS_NIX_STATE_DIR="$CLIENT_STATE_ROOT/var/nix" \
    "$AOS_BIN" cache push "$TEST_STORE_PATH" \
    --to "http://127.0.0.1:15000/default" \
    --compression zstd \
    --token "$PROV_TOKEN" > /tmp/cache-push-http-first.out 2>&1; then
    cat /tmp/cache-push-http-first.out
    echo "FAIL: HTTP cache push failed"
    exit 1
  fi
  cat /tmp/cache-push-http-first.out
  "$GREP_BIN" -F -q "1/1 paths need uploading" /tmp/cache-push-http-first.out || \
    { echo "FAIL: first push did not upload missing path"; FAIL=1; }
  test -d "$SERVER_STORE_PATH" || { echo "FAIL: server store path missing after upload"; FAIL=1; }
  test -x "$SERVER_STORE_PATH/bin/http-test" || \
    { echo "FAIL: server imported executable missing"; FAIL=1; }
  promote_view_path "$SERVER_AOS_ROOT" default bin "$SERVER_STORE_PATH"

  echo "==> Test: server reports hash present after upload"
  QM_AFTER=$("$CURL_BIN" -s \
    -X POST -H "Authorization: Bearer $ACCESS_TOKEN" \
    -H "Content-Type: application/json" \
    -d "{\"paths\":[\"$TEST_STORE_HASH\"]}" \
    http://127.0.0.1:15000/default/query-missing)
  echo "query-missing after: $QM_AFTER"
  echo "$QM_AFTER" | "$JQ_BIN" -e '.missing == []' >/dev/null || \
    { echo "FAIL: server still reported hash missing after upload"; FAIL=1; }

  echo "==> Test: repeat push is a no-op"
  if ! AOS_ROOT="$SERVER_AOS_ROOT" \
    AOS_NIX_STORE_DIR="$SERVER_AOS_ROOT/store" \
    AOS_NIX_STATE_DIR="$CLIENT_STATE_ROOT/var/nix" \
    "$AOS_BIN" cache push "$TEST_STORE_PATH" \
    --to "http://127.0.0.1:15000/default" \
    --compression zstd \
    --token "$PROV_TOKEN" > /tmp/cache-push-http-second.out 2>&1; then
    cat /tmp/cache-push-http-second.out
    echo "FAIL: repeat HTTP cache push failed"
    exit 1
  fi
  cat /tmp/cache-push-http-second.out
  "$GREP_BIN" -F -q "All paths already cached." /tmp/cache-push-http-second.out || \
    { echo "FAIL: repeat push did not detect cached path"; FAIL=1; }

  echo "==> Test: verify narinfo queryable via HTTP GET"
  HTTP_CODE=$("$CURL_BIN" -s -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:15000/default/$TEST_STORE_HASH.narinfo")
  echo "==> narinfo HTTP code: $HTTP_CODE"
  test "$HTTP_CODE" = "200" || { echo "FAIL: expected narinfo HTTP 200"; FAIL=1; }

  NARINFO=$("$CURL_BIN" -sf "http://127.0.0.1:15000/default/$TEST_STORE_HASH.narinfo")
  echo "$NARINFO" > /tmp/cache-push-http.narinfo
  echo "$NARINFO"
  echo "$NARINFO" | "$GREP_BIN" -F -q "StorePath: $SERVER_STORE_PATH" || \
    { echo "FAIL: narinfo missing server store path"; FAIL=1; }
  echo "$NARINFO" | "$GREP_BIN" -F -q "URL: nar/" || \
    { echo "FAIL: narinfo missing NAR URL"; FAIL=1; }
  NAR_URL=$(echo "$NARINFO" | "$GREP_BIN" "^URL:" | "$CUT_BIN" -d' ' -f2)
  test -n "$NAR_URL" || { echo "FAIL: empty NAR URL"; FAIL=1; }
  "$CURL_BIN" -sf "http://127.0.0.1:15000/default/$NAR_URL" \
    -o /tmp/cache-push-http.nar
  NAR_SIZE=$("$STAT_BIN" -c%s /tmp/cache-push-http.nar)
  test "$NAR_SIZE" -gt 0 || { echo "FAIL: downloaded NAR is empty"; FAIL=1; }

  OUTPUT=$("$SERVER_STORE_PATH/bin/http-test")
  echo "$OUTPUT" | "$GREP_BIN" -q "http cache test executed" || \
    { echo "FAIL: unexpected imported executable output: $OUTPUT"; FAIL=1; }

  stop_aos_server

  if [ "$FAIL" -ne 0 ]; then
    echo "==> cache-push-http FAILED"
    exit 1
  fi
  echo "==> cache-push-http passed"
}
