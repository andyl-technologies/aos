# ConnectRPC CacheService QueryMissing and upload/download VM test bodies.
# Embedded by tests/vm/apm/rpc.nix after _aos-serve-helpers.bash and _rpc/_helpers.bash.

run_rpc_cache_query_missing() {
  setup_aos_server_preamble
  write_rpc_server_config
  start_aos_server
  get_aos_auth_token

  FAIL=0

  KNOWN_PATH="/tmp/aos/store/kkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkk-known-1.0"
  mkdir -p "$KNOWN_PATH/bin"
  echo "known" > "$KNOWN_PATH/bin/data"
  "$SQLITE_BIN" "$AOS_ROOT/var/nix/db/db.sqlite" \
    "INSERT INTO ValidPaths (path, hash, registrationTime, narSize, ultimate, sigs) VALUES ('$KNOWN_PATH', 'sha256:kkkk', 1000000, 1024, 1, '''');"

  echo "==> Test: ConnectRPC QueryMissing"
  RPC_RESPONSE=$("$CURL_BIN" -s -X POST \
    -H "Content-Type: application/json" \
    -H "Authorization: Bearer $ACCESS_TOKEN" \
    -d "{\"view\":\"default\",\"store_paths\":[\"$KNOWN_PATH\",\"/nix/store/unknown-path-1.0\"]}" \
    http://127.0.0.1:15000/aos.cache.v1.CacheService/QueryMissing)
  echo "RPC response: $RPC_RESPONSE"
  RPC_MISSING=$(echo "$RPC_RESPONSE" | "$JQ_BIN" '.missing | length' 2>/dev/null || echo "error")
  echo "RPC missing count: $RPC_MISSING"
  test "$RPC_MISSING" = "1" || { echo "FAIL: expected RPC missing count 1, got $RPC_MISSING"; FAIL=1; }

  echo "==> Test: ConnectRPC QueryMissing requires auth"
  RPC_NOAUTH_CODE=$("$CURL_BIN" -s -o /tmp/rpc-query-missing-noauth.json -w '%{http_code}' \
    -X POST -H "Content-Type: application/json" \
    -d "{\"view\":\"default\",\"store_paths\":[\"$KNOWN_PATH\"]}" \
    http://127.0.0.1:15000/aos.cache.v1.CacheService/QueryMissing)
  RPC_NOAUTH=$("$CAT_BIN" /tmp/rpc-query-missing-noauth.json)
  echo "RPC no-auth QueryMissing: HTTP $RPC_NOAUTH_CODE $RPC_NOAUTH"
  test "$RPC_NOAUTH_CODE" = "401" || { echo "FAIL: expected RPC QueryMissing HTTP 401"; FAIL=1; }
  RPC_NOAUTH_ERROR=$(echo "$RPC_NOAUTH" | "$JQ_BIN" -r '.code // empty')
  test "$RPC_NOAUTH_ERROR" = "unauthenticated" || \
    { echo "FAIL: expected unauthenticated RPC QueryMissing error, got $RPC_NOAUTH_ERROR"; FAIL=1; }

  echo "==> Test: REST QueryMissing (1 known, 1 unknown)"
  REST=$("$CURL_BIN" -s -X POST -H "Authorization: Bearer $ACCESS_TOKEN" \
    -H "Content-Type: application/json" \
    -d "{\"paths\":[\"$KNOWN_PATH\",\"/nix/store/unknown-path-1.0\"]}" \
    http://127.0.0.1:15000/default/query-missing)
  echo "REST response: $REST"
  REST_MISSING=$(echo "$REST" | "$JQ_BIN" '.missing | length')
  test "$REST_MISSING" -eq 1 || { echo "FAIL: expected 1 missing, got $REST_MISSING"; FAIL=1; }

  echo "==> Test: all-known returns empty"
  REST2=$("$CURL_BIN" -s -X POST -H "Authorization: Bearer $ACCESS_TOKEN" \
    -H "Content-Type: application/json" \
    -d "{\"paths\":[\"$KNOWN_PATH\"]}" \
    http://127.0.0.1:15000/default/query-missing)
  M2=$(echo "$REST2" | "$JQ_BIN" '.missing | length')
  test "$M2" -eq 0 || { echo "FAIL: expected 0 missing, got $M2"; FAIL=1; }

  echo "==> Test: all-unknown returns all"
  REST3=$("$CURL_BIN" -s -X POST -H "Authorization: Bearer $ACCESS_TOKEN" \
    -H "Content-Type: application/json" \
    -d '{"paths":["/nix/store/fake1-x","/nix/store/fake2-y","/nix/store/fake3-z"]}' \
    http://127.0.0.1:15000/default/query-missing)
  M3=$(echo "$REST3" | "$JQ_BIN" '.missing | length')
  test "$M3" -eq 3 || { echo "FAIL: expected 3 missing, got $M3"; FAIL=1; }

  stop_aos_server
  if [ "$FAIL" -ne 0 ]; then exit 1; fi
  echo "==> rpc-cache-query-missing passed"
}

run_rpc_cache_upload_download() {
  setup_aos_server_preamble
  write_rpc_server_config
  start_aos_server
  get_aos_auth_token

  FAIL=0

  CLIENT_STATE_ROOT=/tmp/aos-rpc-client-state
  init_mock_nix_db "$CLIENT_STATE_ROOT"

  HASH="abababababababababababababababab"
  UPLOAD_PATH="$AOS_ROOT/store/$HASH-rpc-upload-test-1.0"
  mkdir -p "$UPLOAD_PATH/bin"
  echo '#!/bin/sh' > "$UPLOAD_PATH/bin/rpc-upload-test"
  echo 'echo "rpc upload executed"' >> "$UPLOAD_PATH/bin/rpc-upload-test"
  chmod +x "$UPLOAD_PATH/bin/rpc-upload-test"
  echo "upload test data" > "$UPLOAD_PATH/bin/data.txt"
  register_ca_store_path "$UPLOAD_PATH" "$CLIENT_STATE_ROOT" "$AOS_ROOT/store"

  echo "==> Test: path is missing before import"
  BEFORE=$("$CURL_BIN" -s -X POST -H "Authorization: Bearer $ACCESS_TOKEN" \
    -H "Content-Type: application/json" \
    -d "{\"paths\":[\"$HASH\"]}" \
    http://127.0.0.1:15000/default/query-missing)
  echo "query-missing before: $BEFORE"
  echo "$BEFORE" | "$JQ_BIN" -e '.missing == ["'"$HASH"'"]' >/dev/null || \
    { echo "FAIL: RPC upload fixture should be missing before import"; FAIL=1; }

  echo "==> Test: Upload real Nix export via REST PUT"
  NIX_STORE_DIR="$AOS_ROOT/store" NIX_STATE_DIR="$CLIENT_STATE_ROOT/var/nix" \
    "$NIX_STORE_BIN" --export "$UPLOAD_PATH" > /tmp/rpc-upload.export
  HTTP_CODE=$("$CURL_BIN" -s -o /tmp/rpc-upload-response.json -w '%{http_code}' \
    -X PUT -H "Authorization: Bearer $ACCESS_TOKEN" \
    -H "Content-Type: application/octet-stream" \
    --data-binary @/tmp/rpc-upload.export \
    "http://127.0.0.1:15000/default/store/$HASH")
  echo "Upload: HTTP $HTTP_CODE"
  "$CAT_BIN" /tmp/rpc-upload-response.json
  test "$HTTP_CODE" = "200" || { echo "FAIL: expected upload HTTP 200"; FAIL=1; }
  echo "$("$CAT_BIN" /tmp/rpc-upload-response.json)" | "$JQ_BIN" -e '.path == "'"$UPLOAD_PATH"'"' >/dev/null || \
    { echo "FAIL: upload response did not report imported store path"; FAIL=1; }
  promote_view_path "$AOS_ROOT" default bin "$UPLOAD_PATH"

  echo "==> Test: path is present after import"
  AFTER=$("$CURL_BIN" -s -X POST -H "Authorization: Bearer $ACCESS_TOKEN" \
    -H "Content-Type: application/json" \
    -d "{\"paths\":[\"$HASH\"]}" \
    http://127.0.0.1:15000/default/query-missing)
  echo "query-missing after: $AFTER"
  echo "$AFTER" | "$JQ_BIN" -e '.missing == []' >/dev/null || \
    { echo "FAIL: imported path should not be missing"; FAIL=1; }

  echo "==> Test: Download narinfo via REST"
  NARINFO_CODE=$("$CURL_BIN" -s -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:15000/default/$HASH.narinfo")
  echo "Narinfo: HTTP $NARINFO_CODE"
  test "$NARINFO_CODE" = "200" || { echo "FAIL: expected REST narinfo HTTP 200"; FAIL=1; }
  NARINFO=$("$CURL_BIN" -sf "http://127.0.0.1:15000/default/$HASH.narinfo")
  echo "$NARINFO"
  echo "$NARINFO" | "$GREP_BIN" -F -q "StorePath: $UPLOAD_PATH" || \
    { echo "FAIL: REST narinfo missing store path"; FAIL=1; }
  echo "$NARINFO" | "$GREP_BIN" -F -q "URL: nar/" || \
    { echo "FAIL: REST narinfo missing NAR URL"; FAIL=1; }

  echo "==> Test: ConnectRPC GetNarInfo exposes download metadata"
  RPC_NARINFO=$("$CURL_BIN" -s -X POST \
    -H "Content-Type: application/json" \
    -d "{\"view\":\"default\",\"store_hash\":\"$HASH\"}" \
    http://127.0.0.1:15000/aos.cache.v1.CacheService/GetNarInfo)
  echo "RPC GetNarInfo: $RPC_NARINFO"
  RPC_STORE_PATH=$(echo "$RPC_NARINFO" | "$JQ_BIN" -r '.store_path // .storePath // empty')
  RPC_URL=$(echo "$RPC_NARINFO" | "$JQ_BIN" -r '.url // empty')
  RPC_COMPRESSION=$(echo "$RPC_NARINFO" | "$JQ_BIN" -r '.compression // empty')
  RPC_FILE_HASH=$(echo "$RPC_NARINFO" | "$JQ_BIN" -r '.file_hash // .fileHash // empty')
  RPC_FILE_SIZE=$(echo "$RPC_NARINFO" | "$JQ_BIN" -r '.file_size // .fileSize // 0')
  RPC_NAR_HASH=$(echo "$RPC_NARINFO" | "$JQ_BIN" -r '.nar_hash // .narHash // empty')
  RPC_NAR_SIZE=$(echo "$RPC_NARINFO" | "$JQ_BIN" -r '.nar_size // .narSize // 0')
  test "$RPC_STORE_PATH" = "$UPLOAD_PATH" || { echo "FAIL: RPC narinfo store path mismatch"; FAIL=1; }
  echo "$RPC_URL" | "$GREP_BIN" -q '^nar/' || { echo "FAIL: RPC narinfo missing NAR URL"; FAIL=1; }
  test "$RPC_COMPRESSION" = "zstd" || { echo "FAIL: RPC narinfo compression mismatch: $RPC_COMPRESSION"; FAIL=1; }
  echo "$RPC_FILE_HASH" | "$GREP_BIN" -q '^sha256:' || { echo "FAIL: RPC narinfo missing file hash"; FAIL=1; }
  test "$RPC_FILE_SIZE" -gt 0 || { echo "FAIL: RPC narinfo file size missing"; FAIL=1; }
  echo "$RPC_NAR_HASH" | "$GREP_BIN" -q '^sha256:' || { echo "FAIL: RPC narinfo missing NAR hash"; FAIL=1; }
  test "$RPC_NAR_SIZE" -gt 0 || { echo "FAIL: RPC narinfo NAR size missing"; FAIL=1; }

  echo "==> Test: Download NAR URL from RPC metadata"
  "$CURL_BIN" -sf -o /tmp/downloaded.nar \
    -H "Authorization: Bearer $ACCESS_TOKEN" \
    "http://127.0.0.1:15000/default/$RPC_URL"
  DL_SIZE=$("$STAT_BIN" -c%s /tmp/downloaded.nar)
  echo "Downloaded NAR: $DL_SIZE bytes"
  test "$DL_SIZE" -gt 0 || { echo "FAIL: downloaded NAR is empty"; FAIL=1; }

  echo "==> Test: ConnectRPC GetCacheInfo"
  RPC_CODE=$("$CURL_BIN" -s -o /dev/null -w '%{http_code}' \
    -X POST -H "Content-Type: application/json" \
    -d '{"view":"default"}' \
    http://127.0.0.1:15000/aos.cache.v1.CacheService/GetCacheInfo)
  echo "ConnectRPC GetCacheInfo: HTTP $RPC_CODE"
  test "$RPC_CODE" = "200" || { echo "FAIL: expected GetCacheInfo HTTP 200"; FAIL=1; }

  stop_aos_server
  if [ "$FAIL" -ne 0 ]; then exit 1; fi
  echo "==> rpc-cache-upload-download passed"
}
