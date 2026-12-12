# Stock Nix and storage backend array validation VM test.
# Embedded by tests/vm/apm/registry_validation.nix after _mock-servers.bash.

run_stock_nix_backend_array() {
  set -e
  ip link set lo up || true
  ip addr add 127.0.0.1/8 dev lo 2>/dev/null || true
  export AWS_ACCESS_KEY_ID=aos-test
  export AWS_SECRET_ACCESS_KEY=aos-test-secret
  export AWS_EC2_METADATA_DISABLED=true

  STORE_PATH="$BACKEND_ROOT_TOOL"
  LEAF_PATH="$BACKEND_LEAF_TOOL"
  STORE_HASH=$(basename "$STORE_PATH" | cut -d- -f1)
  LEAF_HASH=$(basename "$LEAF_PATH" | cut -d- -f1)
  create_registry_for_store_path vm-cache "$STORE_PATH"
  nix-store -q --references "$STORE_PATH" > /tmp/backend-root-refs.out
  grep -q "$LEAF_PATH" /tmp/backend-root-refs.out
  grep -q "$LEAF_HASH" "$REG_STORAGE/vm-cache/store/$(printf %.2s "$STORE_HASH")/$STORE_HASH"

  nix --extra-experimental-features nix-command key generate-secret \
    --key-name aos-cache > /tmp/nix-cache.sec
  TRUSTED_PUBLIC_KEY=$(nix --extra-experimental-features nix-command \
    key convert-secret-to-public < /tmp/nix-cache.sec)

  start_s3_server 19000 /tmp/s3-cache-root /tmp/s3-cache-events.jsonl
  start_http_auth_server 19002 /tmp/http-cache-root /tmp/http-cache-events.jsonl
  start_sftp_server
  mkdir -p /tmp/sftp-cache/nar

  # A valid multi-destination upload succeeds for every real backend.
  $APR cache generate --registry vm-cache \
    --output /tmp/generated-cache \
    --key /tmp/nix-cache.sec \
    --priority 37 \
    --no-commit \
    --upload-url file:///tmp/local-cache \
    --upload-url s3://aos-registry-test/cache \
    --upload-url sftp://root@127.0.0.1:2222/tmp/sftp-cache \
    --s3-region us-east-1 \
    --s3-endpoint http://127.0.0.1:19000 \
    --ssh-key /tmp/sftp-client-key \
    > /tmp/cache-generate.log 2>&1
  cat /tmp/cache-generate.log

  # An invalid --upload-url is now rejected up front: the remote cache
  # membership checker is created for every destination before any
  # upload, so a single bad URL fails the whole generate fast (no
  # partial-success accounting).
  set +e
  $APR cache generate --registry vm-cache \
    --output /tmp/generated-cache-invalid-url \
    --key /tmp/nix-cache.sec \
    --no-commit \
    --upload-url file:///tmp/local-cache-invalid \
    --upload-url not-a-url \
    > /tmp/cache-generate-invalid-url.log 2>&1
  INVALID_STATUS=$?
  set -e
  cat /tmp/cache-generate-invalid-url.log
  test "$INVALID_STATUS" -ne 0
  grep -q "not-a-url" /tmp/cache-generate-invalid-url.log

  test -f /tmp/generated-cache/nix-cache-info
  test -f "/tmp/generated-cache/$STORE_HASH.narinfo"
  test -f "/tmp/generated-cache/$LEAF_HASH.narinfo"
  NARINFO_COUNT=$(find /tmp/generated-cache -maxdepth 1 -name '*.narinfo' | wc -l | tr -d ' ')
  test "$NARINFO_COUNT" -gt 1
  grep -q "Sig: aos-cache:" "/tmp/generated-cache/$STORE_HASH.narinfo"
  grep -q "Priority: 37" /tmp/generated-cache/nix-cache-info

  test -f /tmp/local-cache/nix-cache-info
  test -f "/tmp/local-cache/$STORE_HASH.narinfo"
  test -f "/tmp/local-cache/$LEAF_HASH.narinfo"
  test -f "/tmp/sftp-cache/$STORE_HASH.narinfo"
  test -f "/tmp/sftp-cache/$LEAF_HASH.narinfo"
  test -f "/tmp/s3-cache-root/aos-registry-test/cache/$STORE_HASH.narinfo"
  test -f "/tmp/s3-cache-root/aos-registry-test/cache/$LEAF_HASH.narinfo"
  cmp "/tmp/generated-cache/$STORE_HASH.narinfo" "/tmp/local-cache/$STORE_HASH.narinfo"
  cmp "/tmp/generated-cache/$STORE_HASH.narinfo" "/tmp/sftp-cache/$STORE_HASH.narinfo"
  cmp "/tmp/generated-cache/$STORE_HASH.narinfo" \
    "/tmp/s3-cache-root/aos-registry-test/cache/$STORE_HASH.narinfo"

  set +e
  $APR cache generate --registry vm-cache \
    --output /tmp/generated-cache-http-missing-auth \
    --key /tmp/nix-cache.sec \
    --priority 39 \
    --no-commit \
    --upload-url http://127.0.0.1:19002/protected-cache \
    > /tmp/cache-generate-http-missing-auth.log 2>&1
  HTTP_MISSING_AUTH_STATUS=$?
  set -e
  cat /tmp/cache-generate-http-missing-auth.log
  test "$HTTP_MISSING_AUTH_STATUS" -ne 0
  grep -q "HTTP 401" /tmp/cache-generate-http-missing-auth.log
  test ! -e /tmp/http-cache-root/protected-cache/nix-cache-info

  $APR cache generate --registry vm-cache \
    --output /tmp/generated-cache-http-auth \
    --key /tmp/nix-cache.sec \
    --priority 39 \
    --no-commit \
    --upload-url http://127.0.0.1:19002/protected-cache \
    --http-user aos-uploader \
    --http-password cache-secret \
    --header "X-AOS-Fixture: registry-validation" \
    > /tmp/cache-generate-http-auth.log 2>&1
  cat /tmp/cache-generate-http-auth.log
  test -f /tmp/http-cache-root/protected-cache/nix-cache-info
  test -f "/tmp/http-cache-root/protected-cache/$STORE_HASH.narinfo"
  test -f "/tmp/http-cache-root/protected-cache/$LEAF_HASH.narinfo"
  find /tmp/http-cache-root/protected-cache/nar -type f | grep -q .
  cmp "/tmp/generated-cache-http-auth/$STORE_HASH.narinfo" \
    "/tmp/http-cache-root/protected-cache/$STORE_HASH.narinfo"
  grep -q "Priority: 39" /tmp/http-cache-root/protected-cache/nix-cache-info
  set +e
  python3 - /tmp/http-cache-events.jsonl "$STORE_HASH" "$LEAF_HASH" \
    > /tmp/assert-http-auth-cache.log 2>&1 << 'PY'
import json
import sys

events_path, store_hash, leaf_hash = sys.argv[1], sys.argv[2], sys.argv[3]
with open(events_path, encoding="utf-8") as f:
    events = [json.loads(line) for line in f if line.strip()]

if not any(event["auth_ok"] is False for event in events):
    raise AssertionError("missing unauthenticated failure event")

ok_events = [event for event in events if event["auth_ok"] is True]
if not ok_events:
    raise AssertionError("missing authenticated upload events")
if any(event["fixture_header"] != "registry-validation" for event in ok_events):
    raise AssertionError(f"authenticated event lost custom header: {ok_events}")
if not any(event["path"] == f"protected-cache/{store_hash}.narinfo" for event in ok_events):
    raise AssertionError("authenticated upload did not write narinfo")
if not any(event["path"] == f"protected-cache/{leaf_hash}.narinfo" for event in ok_events):
    raise AssertionError("authenticated upload did not write dependency narinfo")
if not any(event["path"] == "protected-cache/nix-cache-info" for event in ok_events):
    raise AssertionError("authenticated upload did not write nix-cache-info")
if not any(event["path"].startswith("protected-cache/nar/") for event in ok_events):
    raise AssertionError("authenticated upload did not write NAR body")
PY
  HTTP_AUTH_ASSERT_STATUS=$?
  set -e
  cat /tmp/assert-http-auth-cache.log
  if [ "$HTTP_AUTH_ASSERT_STATUS" -ne 0 ]; then
    exit 1
  fi

  {
    printf "%s\n" "[registry]"
    printf "%s\n" "name = \"vm-cache\""
    printf "%s\n" "url = \"file:///tmp/vm-cache-origin\""
    printf "%s\n" "priority = 500"
    printf "%s\n" ""
    printf "%s\n" "[registry.upload_auth]"
    printf "%s\n" "s3_region = \"us-east-1\""
    printf "%s\n" "s3_endpoint = \"http://127.0.0.1:19000\""
    printf "%s\n" "ssh_key = \"/tmp/sftp-client-key\""
  } > "$APM_CONFIG/registries.d/vm-cache.toml"

  mkdir -p /tmp/sftp-cache-config/nar
  $APR cache generate --registry vm-cache \
    --output /tmp/generated-cache-config-auth \
    --key /tmp/nix-cache.sec \
    --priority 38 \
    --no-commit \
    --upload-url file:///tmp/local-cache-config \
    --upload-url s3://aos-registry-test/config-cache \
    --upload-url sftp://root@127.0.0.1:2222/tmp/sftp-cache-config \
    > /tmp/cache-generate-config-auth.log 2>&1
  cat /tmp/cache-generate-config-auth.log

  test -f /tmp/local-cache-config/nix-cache-info
  test -f "/tmp/local-cache-config/$STORE_HASH.narinfo"
  test -f "/tmp/local-cache-config/$LEAF_HASH.narinfo"
  test -f "/tmp/sftp-cache-config/$STORE_HASH.narinfo"
  test -f "/tmp/sftp-cache-config/$LEAF_HASH.narinfo"
  test -f "/tmp/s3-cache-root/aos-registry-test/config-cache/$STORE_HASH.narinfo"
  test -f "/tmp/s3-cache-root/aos-registry-test/config-cache/$LEAF_HASH.narinfo"
  cmp "/tmp/generated-cache-config-auth/$STORE_HASH.narinfo" \
    "/tmp/local-cache-config/$STORE_HASH.narinfo"
  cmp "/tmp/generated-cache-config-auth/$STORE_HASH.narinfo" \
    "/tmp/sftp-cache-config/$STORE_HASH.narinfo"
  cmp "/tmp/generated-cache-config-auth/$STORE_HASH.narinfo" \
    "/tmp/s3-cache-root/aos-registry-test/config-cache/$STORE_HASH.narinfo"
  grep -q "Priority: 38" /tmp/generated-cache-config-auth/nix-cache-info

  PYTHONUNBUFFERED=1 python3 -m http.server 18080 --bind 127.0.0.1 \
    --directory /tmp/generated-cache > /tmp/static-cache-http.log 2>&1 &
  HTTP_PID=$!
  for _i in 1 2 3 4 5 6 7 8 9 10; do
    if curl -sf http://127.0.0.1:18080/nix-cache-info >/dev/null; then
      break
    fi
    sleep 1
  done

  nix --extra-experimental-features nix-command \
    --option require-sigs true \
    --option trusted-public-keys "$TRUSTED_PUBLIC_KEY" \
    path-info --store http://127.0.0.1:18080 "$STORE_PATH" \
    > /tmp/stock-nix-path-info.out
  grep -q "$STORE_PATH" /tmp/stock-nix-path-info.out

  nix-store --delete --ignore-liveness "$STORE_PATH" > /tmp/delete-backend-root.out 2>&1 || {
    cat /tmp/delete-backend-root.out
    exit 1
  }
  nix-store --delete --ignore-liveness "$LEAF_PATH" > /tmp/delete-backend-leaf.out 2>&1 || {
    cat /tmp/delete-backend-leaf.out
    exit 1
  }
  if nix-store --check-validity "$STORE_PATH" > /tmp/backend-root-missing.out 2>&1; then
    cat /tmp/backend-root-missing.out
    exit 1
  fi
  if nix-store --check-validity "$LEAF_PATH" > /tmp/backend-leaf-missing.out 2>&1; then
    cat /tmp/backend-leaf-missing.out
    exit 1
  fi

  nix --extra-experimental-features nix-command \
    --option require-sigs true \
    --option trusted-public-keys "$TRUSTED_PUBLIC_KEY" \
    copy --from http://127.0.0.1:18080 "$STORE_PATH" \
    > /tmp/stock-nix-copy.out 2>&1 || {
    cat /tmp/stock-nix-copy.out
    exit 1
  }
  cat /tmp/stock-nix-copy.out
  nix-store --check-validity "$STORE_PATH" > /tmp/backend-root-valid.out 2>&1 || {
    cat /tmp/backend-root-valid.out
    exit 1
  }
  nix-store --check-validity "$LEAF_PATH" > /tmp/backend-leaf-valid.out 2>&1 || {
    cat /tmp/backend-leaf-valid.out
    exit 1
  }
  "$STORE_PATH/bin/registry-backend-root" > /tmp/stock-nix-run.out || {
    cat /tmp/stock-nix-run.out
    exit 1
  }
  grep -q "^registry-backend-root via registry-backend-leaf 1.0.0$" /tmp/stock-nix-run.out || {
    cat /tmp/stock-nix-run.out
    exit 1
  }
  NAR_GETS=$(grep -E 'GET /nar/.*\.nar\.zst HTTP/' /tmp/static-cache-http.log 2>/dev/null | wc -l | tr -d ' ')
  test "$NAR_GETS" -ge 2 || {
    cat /tmp/static-cache-http.log || true
    exit 1
  }

  echo "registry stock Nix + backend array validation passed"
}
