# BuildService streaming logs and validation VM test body.
# Embedded by tests/vm/apm/rpc.nix after _aos-serve-helpers.bash and _rpc/_helpers.bash.

run_rpc_build_stream() {
  setup_aos_server_preamble
  init_real_build_nix_db "$AOS_ROOT"
  write_rpc_server_config
  start_aos_server
  get_aos_auth_token

  FAIL=0

  "$CAT_BIN" > /tmp/rpc-build-log.nix << NIXEOF
let
  bash = builtins.storePath "$BASH_STORE";
  fixtureBuilder = builtins.storePath "$RPC_BUILD_FIXTURE_BUILDER";
in
  derivation {
    name = "rpc-build-log-fixture";
    system = "x86_64-linux";
    builder = "\${fixtureBuilder}/bin/rpc-build-log-fixture-builder";
    args = [
      "\${bash}"
    ];
  }
NIXEOF

  BUILD_DRV=$(NIX_STORE_DIR=/nix/store NIX_STATE_DIR="$AOS_ROOT/var/nix" \
    "$NIX_INSTANTIATE_BIN" /tmp/rpc-build-log.nix)
  echo "Real build derivation: $BUILD_DRV"
  echo "$BUILD_DRV" | "$GREP_BIN" -q '^/nix/store/.*\.drv$' || \
    { echo "FAIL: nix-instantiate did not return a .drv"; FAIL=1; }

  echo "==> Test: REST Build streams a real derivation"
  rm -f /tmp/build-real.sse
  "$CURL_BIN" -sN -X POST \
    -H "Authorization: Bearer $ACCESS_TOKEN" \
    "http://127.0.0.1:15000/default/build?drv=$BUILD_DRV" \
    > /tmp/build-real.sse 2>/tmp/build-real.curl.err &
  BUILD_STREAM_PID=$!
  for _i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
    if "$GREP_BIN" -q '^event: complete$' /tmp/build-real.sse; then break; fi
    if "$GREP_BIN" -q '^event: error$' /tmp/build-real.sse; then break; fi
    sleep 1
  done
  kill "$BUILD_STREAM_PID" 2>/dev/null || true
  wait "$BUILD_STREAM_PID" 2>/dev/null || true
  if "$GREP_BIN" -q '^event: error$' /tmp/build-real.sse; then
    echo "Build error event:"
    "$GREP_BIN" -A1 '^event: error$' /tmp/build-real.sse | "$TAIL_BIN" -c 2000
  fi

  "$GREP_BIN" -q '^event: status$' /tmp/build-real.sse || \
    { echo "FAIL: real build stream missing status event"; FAIL=1; }
  "$GREP_BIN" -q '^event: log$' /tmp/build-real.sse || \
    { echo "FAIL: real build stream missing log event"; FAIL=1; }
  "$GREP_BIN" -q '^event: complete$' /tmp/build-real.sse || \
    { echo "FAIL: real build stream missing complete event"; FAIL=1; }
  if "$GREP_BIN" -q '^event: error$' /tmp/build-real.sse; then
    echo "FAIL: real build emitted error event"
    FAIL=1
  fi
  "$GREP_BIN" -q 'rpc build fixture: configure' /tmp/build-real.sse || \
    { echo "FAIL: real build stream missing configure log"; FAIL=1; }
  "$GREP_BIN" -q 'rpc build fixture: carriage-after' /tmp/build-real.sse || \
    { echo "FAIL: real build stream missing carriage-return log"; FAIL=1; }
  "$GREP_BIN" -q 'xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx' /tmp/build-real.sse || \
    { echo "FAIL: real build stream missing delimiter-free log chunk"; FAIL=1; }
  "$GREP_BIN" -q 'rpc build fixture: eof-tail-without-newline' /tmp/build-real.sse || \
    { echo "FAIL: real build stream missing unterminated EOF log tail"; FAIL=1; }

  BUILD_OUT=$(NIX_STORE_DIR=/nix/store NIX_STATE_DIR="$AOS_ROOT/var/nix" \
    "$NIX_STORE_BIN" -q --outputs "$BUILD_DRV")
  "$BUILD_OUT/bin/rpc-build-log-fixture" > /tmp/rpc-build-output.txt
  "$GREP_BIN" -q 'rpc build fixture executed' /tmp/rpc-build-output.txt || \
    { echo "FAIL: built output did not execute"; FAIL=1; }

  echo "==> Test: REST Build replays completed build logs"
  rm -f /tmp/build-replay.sse
  "$CURL_BIN" -sN -X POST \
    -H "Authorization: Bearer $ACCESS_TOKEN" \
    -H "Last-Event-ID: 0" \
    "http://127.0.0.1:15000/default/build?drv=$BUILD_DRV" \
    > /tmp/build-replay.sse 2>/tmp/build-replay.curl.err &
  REPLAY_STREAM_PID=$!
  for _i in 1 2 3 4 5; do
    if "$GREP_BIN" -q '^event: complete$' /tmp/build-replay.sse; then break; fi
    sleep 1
  done
  kill "$REPLAY_STREAM_PID" 2>/dev/null || true
  wait "$REPLAY_STREAM_PID" 2>/dev/null || true

  "$GREP_BIN" -q '^event: log$' /tmp/build-replay.sse || \
    { echo "FAIL: replay stream missing log event"; FAIL=1; }
  "$GREP_BIN" -q '^event: complete$' /tmp/build-replay.sse || \
    { echo "FAIL: replay stream missing complete event"; FAIL=1; }
  "$GREP_BIN" -q 'rpc build fixture: eof-tail-without-newline' /tmp/build-replay.sse || \
    { echo "FAIL: replay stream missing unterminated EOF log tail"; FAIL=1; }

  echo "==> Test: Build rejects non-existent derivation"
  HTTP_CODE=$("$CURL_BIN" -s -o /tmp/build-resp.json -w '%{http_code}' \
    -X POST -H "Authorization: Bearer $ACCESS_TOKEN" \
    "http://127.0.0.1:15000/default/build?drv=/nix/store/00000000000000000000000000000000-fake.drv")
  echo "Build: HTTP $HTTP_CODE"
  test "$HTTP_CODE" = "400" || { echo "FAIL: expected REST build HTTP 400"; FAIL=1; }

  echo "==> Test: ConnectRPC Build rejects invalid derivation"
  write_connect_json_request \
    '{"view":"default","derivation":"/nix/store/00000000000000000000000000000000-fake.drv"}' \
    /tmp/rpc-build-invalid.req
  RPC_CODE=$("$CURL_BIN" -s -o /tmp/rpc-build-invalid.json -w '%{http_code}' \
    -X POST \
    -H "Content-Type: application/connect+json" \
    -H "Connect-Protocol-Version: 1" \
    -H "Authorization: Bearer $ACCESS_TOKEN" \
    --data-binary @/tmp/rpc-build-invalid.req \
    http://127.0.0.1:15000/aos.build.v1.BuildService/Build)
  RPC_RESP=$(connect_json_payload /tmp/rpc-build-invalid.json)
  echo "RPC Build: HTTP $RPC_CODE $RPC_RESP"
  test "$RPC_CODE" = "200" || { echo "FAIL: expected RPC build streaming HTTP 200"; FAIL=1; }
  ERROR_CODE=$(echo "$RPC_RESP" | "$JQ_BIN" -r '.error.code // empty')
  test "$ERROR_CODE" = "invalid_argument" || { echo "FAIL: expected invalid_argument, got $ERROR_CODE"; FAIL=1; }

  echo "==> Test: BuildClosure rejects empty list"
  write_connect_json_request '{"view":"default","derivations":[]}' /tmp/rpc-build-closure-empty.req
  RPC_CODE2=$("$CURL_BIN" -s -o /tmp/rpc-build-closure-empty.json -w '%{http_code}' \
    -X POST \
    -H "Content-Type: application/connect+json" \
    -H "Connect-Protocol-Version: 1" \
    -H "Authorization: Bearer $ACCESS_TOKEN" \
    --data-binary @/tmp/rpc-build-closure-empty.req \
    http://127.0.0.1:15000/aos.build.v1.BuildService/BuildClosure)
  RPC_RESP2=$(connect_json_payload /tmp/rpc-build-closure-empty.json)
  echo "RPC BuildClosure: HTTP $RPC_CODE2 $RPC_RESP2"
  test "$RPC_CODE2" = "200" || { echo "FAIL: expected RPC build-closure streaming HTTP 200"; FAIL=1; }
  ERROR_CODE2=$(echo "$RPC_RESP2" | "$JQ_BIN" -r '.error.code // empty')
  test "$ERROR_CODE2" = "invalid_argument" || { echo "FAIL: expected invalid_argument, got $ERROR_CODE2"; FAIL=1; }

  echo "==> Test: ConnectRPC Build requires auth"
  write_connect_json_request \
    '{"view":"default","derivation":"/nix/store/00000000000000000000000000000000-fake.drv"}' \
    /tmp/rpc-build-noauth.req
  RPC_NOAUTH_CODE=$("$CURL_BIN" -s -o /tmp/rpc-build-noauth.json -w '%{http_code}' \
    -X POST \
    -H "Content-Type: application/connect+json" \
    -H "Connect-Protocol-Version: 1" \
    --data-binary @/tmp/rpc-build-noauth.req \
    http://127.0.0.1:15000/aos.build.v1.BuildService/Build)
  RPC_NOAUTH=$(connect_json_payload /tmp/rpc-build-noauth.json)
  echo "RPC Build no-auth: HTTP $RPC_NOAUTH_CODE $RPC_NOAUTH"
  test "$RPC_NOAUTH_CODE" = "200" || { echo "FAIL: expected RPC build no-auth streaming HTTP 200"; FAIL=1; }
  RPC_NOAUTH_ERROR=$(echo "$RPC_NOAUTH" | "$JQ_BIN" -r '.error.code // empty')
  test "$RPC_NOAUTH_ERROR" = "unauthenticated" || \
    { echo "FAIL: expected unauthenticated RPC build error, got $RPC_NOAUTH_ERROR"; FAIL=1; }

  echo "==> Test: Build requires auth"
  NOAUTH=$("$CURL_BIN" -s -o /dev/null -w '%{http_code}' \
    -X POST "http://127.0.0.1:15000/default/build?drv=/nix/store/fake.drv")
  test "$NOAUTH" = "401" || { echo "FAIL: expected 401, got $NOAUTH"; FAIL=1; }

  stop_aos_server
  if [ "$FAIL" -ne 0 ]; then exit 1; fi
  echo "==> rpc-build-stream passed"
}
