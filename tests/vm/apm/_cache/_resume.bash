# Partial-download HTTP range resume VM test body.
# Embedded by tests/vm/apm/cache.nix after _aos-serve-helpers.bash.

run_cache_resume() {
  setup_aos_server_preamble
  CLIENT_STATE_ROOT=/tmp/aos-resume-client-state
  SERVER_AOS_ROOT=/tmp/aos-resume-server
  init_mock_nix_db "$CLIENT_STATE_ROOT"
  init_mock_nix_db "$SERVER_AOS_ROOT"
  write_aos_server_config
  start_aos_server
  get_aos_auth_token

  FAIL=0

  # Create and push a test path
  HASH="22222222222222222222222222222222"
  TEST_PATH="$SERVER_AOS_ROOT/store/$HASH-resume-test-1.0"
  mkdir -p "$TEST_PATH/data"
  dd if=/dev/urandom of="$TEST_PATH/data/payload.bin" bs=1024 count=64 2>/dev/null
  register_ca_store_path "$TEST_PATH" "$CLIENT_STATE_ROOT" "$SERVER_AOS_ROOT/store"

  echo "==> Push test path to server"
  if ! AOS_ROOT="$SERVER_AOS_ROOT" \
    AOS_NIX_STORE_DIR="$SERVER_AOS_ROOT/store" \
    AOS_NIX_STATE_DIR="$CLIENT_STATE_ROOT/var/nix" \
    "$AOS_BIN" cache push "$TEST_PATH" \
    --to "http://127.0.0.1:15000/default" \
    --token "$PROV_TOKEN" > /tmp/cache-resume-push.out 2>&1; then
    cat /tmp/cache-resume-push.out
    echo "FAIL: cache push failed"
    exit 1
  fi
  cat /tmp/cache-resume-push.out
  "$GREP_BIN" -F -q "1/1 paths need uploading" /tmp/cache-resume-push.out || \
    { echo "FAIL: resume fixture was not uploaded"; FAIL=1; }
  promote_view_path "$SERVER_AOS_ROOT" default bin "$TEST_PATH"

  echo "==> Test: simulate partial download"
  NARINFO=$("$CURL_BIN" -sf "http://127.0.0.1:15000/default/$HASH.narinfo")
  echo "narinfo: $NARINFO"
  echo "$NARINFO" | "$GREP_BIN" -F -q "StorePath: $TEST_PATH" || \
    { echo "FAIL: narinfo missing store path"; FAIL=1; }
  echo "$NARINFO" | "$GREP_BIN" -F -q "URL: nar/" || \
    { echo "FAIL: narinfo missing NAR URL"; FAIL=1; }

  NAR_URL=$(echo "$NARINFO" | "$GREP_BIN" "^URL:" | "$CUT_BIN" -d' ' -f2)
  test -n "$NAR_URL" || { echo "FAIL: empty NAR URL"; FAIL=1; }
  echo "==> NAR URL: $NAR_URL"

  FULL_CODE=$("$CURL_BIN" -s -w '%{http_code}' \
    "http://127.0.0.1:15000/default/$NAR_URL" \
    -o /tmp/full.nar)
  echo "==> Full download HTTP $FULL_CODE"
  test "$FULL_CODE" = "200" || { echo "FAIL: full NAR download failed"; FAIL=1; }
  FULL_SIZE=$("$STAT_BIN" -c%s /tmp/full.nar)
  echo "==> Full: $FULL_SIZE bytes"
  test "$FULL_SIZE" -gt 1024 || { echo "FAIL: full NAR too small for range test"; FAIL=1; }

  # Download first 1024 bytes (partial)
  PARTIAL_CODE=$("$CURL_BIN" -s -D /tmp/partial.headers -r 0-1023 \
    -w '%{http_code}' "http://127.0.0.1:15000/default/$NAR_URL" \
    -o /tmp/partial.nar)
  echo "==> Partial download HTTP $PARTIAL_CODE"
  test "$PARTIAL_CODE" = "206" || { echo "FAIL: partial NAR download did not return 206"; FAIL=1; }
  PARTIAL_SIZE=$("$STAT_BIN" -c%s /tmp/partial.nar)
  echo "==> Partial: $PARTIAL_SIZE bytes"
  test "$PARTIAL_SIZE" -eq 1024 || { echo "FAIL: expected 1024-byte partial"; FAIL=1; }
  "$GREP_BIN" -i -q '^content-range: bytes 0-1023/' /tmp/partial.headers || \
    { echo "FAIL: partial response missing Content-Range"; cat /tmp/partial.headers; FAIL=1; }

  # Resume from partial offset.
  REST_CODE=$("$CURL_BIN" -s -D /tmp/rest.headers -r "$PARTIAL_SIZE-" \
    -w '%{http_code}' "http://127.0.0.1:15000/default/$NAR_URL" \
    -o /tmp/rest.nar)
  echo "==> Resume download HTTP $REST_CODE"
  test "$REST_CODE" = "206" || { echo "FAIL: resume NAR download did not return 206"; FAIL=1; }
  "$GREP_BIN" -i -q "^content-range: bytes $PARTIAL_SIZE-" /tmp/rest.headers || \
    { echo "FAIL: resume response missing Content-Range"; cat /tmp/rest.headers; FAIL=1; }

  "$CAT_BIN" /tmp/partial.nar /tmp/rest.nar > /tmp/resumed.nar
  RESUMED_SIZE=$("$STAT_BIN" -c%s /tmp/resumed.nar)
  echo "==> Resumed: $RESUMED_SIZE bytes"
  test "$RESUMED_SIZE" -eq "$FULL_SIZE" || \
    { echo "FAIL: resumed NAR size does not match full download"; FAIL=1; }
  FULL_HASH=$("$SHA256SUM_BIN" /tmp/full.nar | "$CUT_BIN" -d' ' -f1)
  RESUMED_HASH=$("$SHA256SUM_BIN" /tmp/resumed.nar | "$CUT_BIN" -d' ' -f1)
  test "$RESUMED_HASH" = "$FULL_HASH" || \
    { echo "FAIL: resumed NAR hash does not match full download"; FAIL=1; }
  echo "==> Resume simulation complete"

  echo "==> Verify content-range capability"
  CACHE_INFO=$("$CURL_BIN" -s http://127.0.0.1:15000/default/nix-cache-info)
  echo "$CACHE_INFO" | "$GREP_BIN" -q "content-range" || \
    { echo "FAIL: content-range not in capabilities"; FAIL=1; }

  stop_aos_server

  if [ "$FAIL" -ne 0 ]; then
    echo "==> cache-resume FAILED"
    exit 1
  fi
  echo "==> cache-resume passed"
}
