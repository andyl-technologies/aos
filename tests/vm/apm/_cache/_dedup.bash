# Shared-dependency cache deduplication VM test body.
# Embedded by tests/vm/apm/cache.nix after _aos-serve-helpers.bash.

run_cache_dedup() {
  setup_aos_server_preamble
  CLIENT_STATE_ROOT=/tmp/aos-dedup-client-state
  SERVER_AOS_ROOT=/tmp/aos-dedup-server
  init_mock_nix_db "$CLIENT_STATE_ROOT"
  init_mock_nix_db "$SERVER_AOS_ROOT"
  write_aos_server_config
  start_aos_server
  get_aos_auth_token

  FAIL=0

  # Create shared deps
  LIBZ_HASH="dddddddddddddddddddddddddddddddd"
  LIBSSL_HASH="gggggggggggggggggggggggggggggggg"
  PKG_A_HASH="ffffffffffffffffffffffffffffffff"
  PKG_B_HASH="11111111111111111111111111111111"

  LIBZ="$SERVER_AOS_ROOT/store/$LIBZ_HASH-libz-1.0"
  mkdir -p "$LIBZ/lib"
  echo "libz stub" > "$LIBZ/lib/libz.so"
  register_ca_store_path "$LIBZ" "$CLIENT_STATE_ROOT" "$SERVER_AOS_ROOT/store"

  LIBSSL="$SERVER_AOS_ROOT/store/$LIBSSL_HASH-libssl-1.0"
  mkdir -p "$LIBSSL/lib"
  echo "libssl stub" > "$LIBSSL/lib/libssl.so"
  register_ca_store_path "$LIBSSL" "$CLIENT_STATE_ROOT" "$SERVER_AOS_ROOT/store"

  # Create packages A and B (both depend on libz, libssl)
  PKG_A="$SERVER_AOS_ROOT/store/$PKG_A_HASH-pkg-a-1.0"
  mkdir -p "$PKG_A/bin"
  echo '#!/bin/sh' > "$PKG_A/bin/pkg-a"
  echo 'echo "pkg-a executed"' >> "$PKG_A/bin/pkg-a"
  chmod +x "$PKG_A/bin/pkg-a"
  register_ca_store_path "$PKG_A" "$CLIENT_STATE_ROOT" "$SERVER_AOS_ROOT/store"

  PKG_B="$SERVER_AOS_ROOT/store/$PKG_B_HASH-pkg-b-1.0"
  mkdir -p "$PKG_B/bin"
  echo '#!/bin/sh' > "$PKG_B/bin/pkg-b"
  echo 'echo "pkg-b executed"' >> "$PKG_B/bin/pkg-b"
  chmod +x "$PKG_B/bin/pkg-b"
  register_ca_store_path "$PKG_B" "$CLIENT_STATE_ROOT" "$SERVER_AOS_ROOT/store"

  echo "==> Query-missing for A closure"
  QM_A=$("$CURL_BIN" -s \
    -X POST -H "Authorization: Bearer $ACCESS_TOKEN" \
    -H "Content-Type: application/json" \
    -d "{\"paths\":[\"$PKG_A_HASH\",\"$LIBZ_HASH\",\"$LIBSSL_HASH\"]}" \
    http://127.0.0.1:15000/default/query-missing)
  echo "query-missing A: $QM_A"
  MISSING_A=$(echo "$QM_A" | "$JQ_BIN" '.missing | length')
  echo "Package A closure: $MISSING_A missing"
  echo "$QM_A" | "$JQ_BIN" -e \
    --arg pkg "$PKG_A_HASH" \
    --arg libz "$LIBZ_HASH" \
    --arg libssl "$LIBSSL_HASH" \
    '(.missing | sort) == ([$pkg, $libz, $libssl] | sort)' >/dev/null || \
    { echo "FAIL: expected package A and shared deps missing before push"; FAIL=1; }

  echo "==> Push package A + deps"
  if ! AOS_ROOT="$SERVER_AOS_ROOT" \
    AOS_NIX_STORE_DIR="$SERVER_AOS_ROOT/store" \
    AOS_NIX_STATE_DIR="$CLIENT_STATE_ROOT/var/nix" \
    "$AOS_BIN" cache push "$PKG_A" "$LIBZ" "$LIBSSL" \
    --to "http://127.0.0.1:15000/default" \
    --token "$PROV_TOKEN" > /tmp/cache-dedup-push-a.out 2>&1; then
    cat /tmp/cache-dedup-push-a.out
    echo "FAIL: package A cache push failed"
    exit 1
  fi
  cat /tmp/cache-dedup-push-a.out
  "$GREP_BIN" -F -q "3/3 paths need uploading" /tmp/cache-dedup-push-a.out || \
    { echo "FAIL: package A push did not upload all initial paths"; FAIL=1; }

  echo "==> Query-missing for B closure (shared deps should be present)"
  QM_B=$("$CURL_BIN" -s \
    -X POST -H "Authorization: Bearer $ACCESS_TOKEN" \
    -H "Content-Type: application/json" \
    -d "{\"paths\":[\"$PKG_B_HASH\",\"$LIBZ_HASH\",\"$LIBSSL_HASH\"]}" \
    http://127.0.0.1:15000/default/query-missing)
  echo "query-missing B: $QM_B"
  MISSING_B=$(echo "$QM_B" | "$JQ_BIN" '.missing | length')
  echo "Package B closure: $MISSING_B missing"
  echo "$QM_B" | "$JQ_BIN" -e --arg pkg "$PKG_B_HASH" \
    '.missing == [$pkg]' >/dev/null || \
    { echo "FAIL: shared deps should be cached before package B push"; FAIL=1; }

  echo "==> Push package B + shared deps"
  if ! AOS_ROOT="$SERVER_AOS_ROOT" \
    AOS_NIX_STORE_DIR="$SERVER_AOS_ROOT/store" \
    AOS_NIX_STATE_DIR="$CLIENT_STATE_ROOT/var/nix" \
    "$AOS_BIN" cache push "$PKG_B" "$LIBZ" "$LIBSSL" \
    --to "http://127.0.0.1:15000/default" \
    --token "$PROV_TOKEN" > /tmp/cache-dedup-push-b.out 2>&1; then
    cat /tmp/cache-dedup-push-b.out
    echo "FAIL: package B cache push failed"
    exit 1
  fi
  cat /tmp/cache-dedup-push-b.out
  "$GREP_BIN" -F -q "1/3 paths need uploading" /tmp/cache-dedup-push-b.out || \
    { echo "FAIL: package B push did not skip cached shared deps"; FAIL=1; }

  echo "==> Verify all B closure paths are cached"
  QM_B_AFTER=$("$CURL_BIN" -s \
    -X POST -H "Authorization: Bearer $ACCESS_TOKEN" \
    -H "Content-Type: application/json" \
    -d "{\"paths\":[\"$PKG_B_HASH\",\"$LIBZ_HASH\",\"$LIBSSL_HASH\"]}" \
    http://127.0.0.1:15000/default/query-missing)
  echo "query-missing B after: $QM_B_AFTER"
  echo "$QM_B_AFTER" | "$JQ_BIN" -e '.missing == []' >/dev/null || \
    { echo "FAIL: package B closure still missing after push"; FAIL=1; }

  promote_view_path "$SERVER_AOS_ROOT" default bin "$PKG_A"
  promote_view_path "$SERVER_AOS_ROOT" default bin "$PKG_B"
  promote_view_path "$SERVER_AOS_ROOT" default bin "$LIBZ"
  promote_view_path "$SERVER_AOS_ROOT" default bin "$LIBSSL"
  for hash in "$PKG_A_HASH" "$PKG_B_HASH" "$LIBZ_HASH" "$LIBSSL_HASH"; do
    HTTP_CODE=$("$CURL_BIN" -s -o /dev/null -w '%{http_code}' \
      "http://127.0.0.1:15000/default/$hash.narinfo")
    echo "narinfo $hash: HTTP $HTTP_CODE"
    test "$HTTP_CODE" = "200" || { echo "FAIL: expected narinfo HTTP 200 for $hash"; FAIL=1; }
  done

  OUTPUT_A=$("$PKG_A/bin/pkg-a")
  echo "$OUTPUT_A" | "$GREP_BIN" -q "pkg-a executed" || \
    { echo "FAIL: unexpected package A output: $OUTPUT_A"; FAIL=1; }
  OUTPUT_B=$("$PKG_B/bin/pkg-b")
  echo "$OUTPUT_B" | "$GREP_BIN" -q "pkg-b executed" || \
    { echo "FAIL: unexpected package B output: $OUTPUT_B"; FAIL=1; }

  stop_aos_server

  if [ "$FAIL" -ne 0 ]; then
    echo "==> cache-dedup FAILED"
    exit 1
  fi
  echo "==> cache-dedup passed"
}
