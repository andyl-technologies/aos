# ConnectRPC AuthService and GcService VM test bodies.
# Embedded by tests/vm/apm/rpc.nix after _aos-serve-helpers.bash and _rpc/_helpers.bash.

run_rpc_auth_token() {
  setup_aos_server_preamble
  write_rpc_server_config
  start_aos_server

  FAIL=0

  echo "==> Step 1: Create provisioning token"
  RESPONSE=$(echo '{"action":"create","views":["default"],"permissions":["read","build","gc"]}' | \
    "$SOCAT_BIN" - UNIX-CONNECT:/tmp/run/aos/bootstrap.sock)
  PROV_TOKEN=$(echo "$RESPONSE" | "$JQ_BIN" -r '.data.token // empty')
  TOKEN_ID=$(echo "$RESPONSE" | "$JQ_BIN" -r '.data.id // empty')
  test -n "$PROV_TOKEN" || { echo "FAIL: no provisioning token"; FAIL=1; }

  echo "==> Step 2: ConnectRPC AuthService.GetToken"
  RPC_TOKEN=$("$CURL_BIN" -s -X POST \
    -H "Content-Type: application/json" \
    -d "{\"provisioning_token\":\"$PROV_TOKEN\"}" \
    http://127.0.0.1:15000/aos.auth.v1.AuthService/GetToken)
  echo "RPC GetToken: $RPC_TOKEN"

  RPC_ACCESS=$(echo "$RPC_TOKEN" | "$JQ_BIN" -r '.access_token // .accessToken // empty' 2>/dev/null)
  RPC_TYPE=$(echo "$RPC_TOKEN" | "$JQ_BIN" -r '.token_type // .tokenType // empty' 2>/dev/null)
  RPC_EXPIRES=$(echo "$RPC_TOKEN" | "$JQ_BIN" -r '.expires_in // .expiresIn // 0' 2>/dev/null)
  RPC_SCOPE=$(echo "$RPC_TOKEN" | "$JQ_BIN" -r '.scope // empty' 2>/dev/null)
  test -n "$RPC_ACCESS" || { echo "FAIL: no JWT from ConnectRPC"; FAIL=1; }
  test "$RPC_TYPE" = "Bearer" || { echo "FAIL: expected Bearer token type, got $RPC_TYPE"; FAIL=1; }
  test "$RPC_EXPIRES" -gt 0 || { echo "FAIL: expected positive token expiry"; FAIL=1; }
  echo "$RPC_SCOPE" | "$GREP_BIN" -F -q "read" || { echo "FAIL: RPC token scope missing read"; FAIL=1; }
  echo "$RPC_SCOPE" | "$GREP_BIN" -F -q "build" || { echo "FAIL: RPC token scope missing build"; FAIL=1; }
  echo "$RPC_SCOPE" | "$GREP_BIN" -F -q "gc" || { echo "FAIL: RPC token scope missing gc"; FAIL=1; }

  echo "==> Step 3: Authenticated query with RPC JWT"
  QM=$("$CURL_BIN" -s -X POST -H "Authorization: Bearer $RPC_ACCESS" \
    -H "Content-Type: application/json" \
    -d '{"paths":["/nix/store/fakepath-1.0"]}' \
    http://127.0.0.1:15000/default/query-missing)
  QM_COUNT=$(echo "$QM" | "$JQ_BIN" '.missing | length')
  test "$QM_COUNT" -eq 1 || { echo "FAIL: auth query failed"; FAIL=1; }

  echo "==> Step 4: Invalid token rejected"
  INVALID_CODE=$("$CURL_BIN" -s -o /dev/null -w '%{http_code}' \
    -X POST -H "Content-Type: application/json" \
    -d '{"provisioning_token":"invalid-garbage-token"}' \
    http://127.0.0.1:15000/aos.auth.v1.AuthService/GetToken)
  echo "Invalid token: HTTP $INVALID_CODE"
  test "$INVALID_CODE" = "401" || { echo "FAIL: expected invalid token HTTP 401"; FAIL=1; }

  stop_aos_server
  if [ "$FAIL" -ne 0 ]; then exit 1; fi
  echo "==> rpc-auth-token passed"
}

run_rpc_gc() {
  setup_aos_server_preamble
  write_rpc_server_config
  start_aos_server
  get_aos_auth_token

  FAIL=0

  for i in 1 2 3 4 5; do
    GC_PATH="/tmp/aos/store/gctest00000000000000000000000000000$i-gc-test-$i"
    mkdir -p "$GC_PATH/bin"
    echo "gc test $i" > "$GC_PATH/bin/data"
    "$SQLITE_BIN" "$AOS_ROOT/var/nix/db/db.sqlite" \
      "INSERT INTO ValidPaths (path, hash, registrationTime, narSize, ultimate, sigs) VALUES ('$GC_PATH', 'sha256:gc$i', 1000000, 1024, 1, '''');"
  done

  TOTAL=$("$SQLITE_BIN" "$AOS_ROOT/var/nix/db/db.sqlite" "SELECT COUNT(*) FROM ValidPaths;")
  echo "==> Total paths: $TOTAL"

  echo "==> Test: ConnectRPC GcService.Collect (dry run)"
  GC_CODE=$("$CURL_BIN" -s -o /tmp/rpc-gc-dry-run.json -w '%{http_code}' \
    -X POST \
    -H "Content-Type: application/json" \
    -H "Authorization: Bearer $ACCESS_TOKEN" \
    -d '{"view":"default","dry_run":true,"collect_store":false}' \
    http://127.0.0.1:15000/aos.gc.v1.GcService/Collect)
  GC_RESP=$("$CAT_BIN" /tmp/rpc-gc-dry-run.json)
  echo "RPC GC: HTTP $GC_CODE $GC_RESP"
  test "$GC_CODE" = "200" || { echo "FAIL: expected RPC GC HTTP 200"; FAIL=1; }
  DRY_RUN=$(echo "$GC_RESP" | "$JQ_BIN" -r '.dry_run // .dryRun // "null"')
  test "$DRY_RUN" = "true" || { echo "FAIL: expected RPC GC dry_run true, got $DRY_RUN"; FAIL=1; }

  echo "==> Test: REST GC (dry run)"
  REST_GC=$("$CURL_BIN" -s -X POST -H "Authorization: Bearer $ACCESS_TOKEN" \
    -H "Content-Type: application/json" \
    -d '{"dry_run":true}' \
    http://127.0.0.1:15000/default/gc)
  echo "REST GC: $REST_GC"
  echo "$REST_GC" | "$JQ_BIN" -e '.dry_run == true' >/dev/null || { echo "FAIL: REST GC dry_run mismatch"; FAIL=1; }

  echo "==> Test: GC with max_size budget"
  GC_BUDGET_CODE=$("$CURL_BIN" -s -o /tmp/rpc-gc-budget.json -w '%{http_code}' \
    -X POST \
    -H "Content-Type: application/json" \
    -H "Authorization: Bearer $ACCESS_TOKEN" \
    -d '{"view":"default","dry_run":true,"collect_store":false,"max_size":1048576}' \
    http://127.0.0.1:15000/aos.gc.v1.GcService/Collect)
  GC_BUDGET=$("$CAT_BIN" /tmp/rpc-gc-budget.json)
  echo "GC with budget: HTTP $GC_BUDGET_CODE $GC_BUDGET"
  test "$GC_BUDGET_CODE" = "200" || { echo "FAIL: expected RPC GC budget HTTP 200"; FAIL=1; }
  GC_BUDGET_DRY_RUN=$(echo "$GC_BUDGET" | "$JQ_BIN" -r '.dry_run // .dryRun // "null"')
  test "$GC_BUDGET_DRY_RUN" = "true" || { echo "FAIL: expected RPC GC budget dry_run true"; FAIL=1; }

  echo "==> Test: ConnectRPC GC requires auth"
  RPC_GC_NOAUTH_CODE=$("$CURL_BIN" -s -o /tmp/rpc-gc-noauth.json -w '%{http_code}' \
    -X POST -H "Content-Type: application/json" \
    -d '{"view":"default","dry_run":true,"collect_store":false}' \
    http://127.0.0.1:15000/aos.gc.v1.GcService/Collect)
  RPC_GC_NOAUTH=$("$CAT_BIN" /tmp/rpc-gc-noauth.json)
  echo "RPC GC no-auth: HTTP $RPC_GC_NOAUTH_CODE $RPC_GC_NOAUTH"
  test "$RPC_GC_NOAUTH_CODE" = "401" || { echo "FAIL: expected RPC GC HTTP 401"; FAIL=1; }
  RPC_GC_NOAUTH_ERROR=$(echo "$RPC_GC_NOAUTH" | "$JQ_BIN" -r '.code // empty')
  test "$RPC_GC_NOAUTH_ERROR" = "unauthenticated" || \
    { echo "FAIL: expected unauthenticated RPC GC error, got $RPC_GC_NOAUTH_ERROR"; FAIL=1; }

  echo "==> Test: GC requires auth"
  NOAUTH=$("$CURL_BIN" -s -o /dev/null -w '%{http_code}' \
    -X POST -H "Content-Type: application/json" \
    -d '{"dry_run":true}' http://127.0.0.1:15000/default/gc)
  test "$NOAUTH" = "401" || { echo "FAIL: expected 401, got $NOAUTH"; FAIL=1; }

  stop_aos_server
  if [ "$FAIL" -ne 0 ]; then exit 1; fi
  echo "==> rpc-gc passed"
}
