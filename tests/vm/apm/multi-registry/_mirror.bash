# Multi-registry mirroring VM test.
# Embedded by tests/vm/apm/multi_registry.nix after _common.bash.

run_multi_registry_mirror() {
      $IP link set lo up || true
      $IP addr add 127.0.0.1/8 dev lo 2>/dev/null || true

      FAIL=0

      # --- Upstream (port 15001) ---
      mkdir -p /tmp/upstream/var/nix/db /tmp/upstream/store /tmp/upstream/meta /tmp/run/upstream
      init_store_db "/tmp/upstream"

      for i in 1 2 3; do
        MPKG="/tmp/upstream/store/mirrortest000000000000000000000$i-mirror-pkg-$i"
        mkdir -p "$MPKG/bin"
        echo "mirror pkg $i" > "$MPKG/bin/data"
        $SQLITE /tmp/upstream/var/nix/db/db.sqlite \
          "INSERT INTO ValidPaths (path, hash, registrationTime, narSize, ultimate, sigs) VALUES ('$MPKG', 'sha256:mirror$i', 1000000, 1024, 1, '''');"
      done

      cat > /tmp/upstream-config.toml << 'CFGEOF'
      listen = "127.0.0.1:15001"
      [[views]]
      name = "default"
      anonymous_read = true
      [bootstrap]
      socket = "/tmp/run/upstream/bootstrap.sock"
      socket_group = "root"
CFGEOF
      AOS_ROOT=/tmp/upstream $AOS serve --config /tmp/upstream-config.toml &
      UPSTREAM_PID=$!

      # --- Mirror (port 15002, starts empty) ---
      mkdir -p /tmp/mirror/var/nix/db /tmp/mirror/store /tmp/mirror/meta /tmp/run/mirror
      init_store_db "/tmp/mirror"

      cat > /tmp/mirror-config.toml << 'CFGEOF'
      listen = "127.0.0.1:15002"
      [[views]]
      name = "default"
      anonymous_read = true
      [bootstrap]
      socket = "/tmp/run/mirror/bootstrap.sock"
      socket_group = "root"
CFGEOF
      AOS_ROOT=/tmp/mirror $AOS serve --config /tmp/mirror-config.toml &
      MIRROR_PID=$!

      for _i in 1 2 3 4 5 6 7 8 9 10; do
        HTTP_UP=$($CURL -s -o /dev/null -w '%{http_code}' http://127.0.0.1:15001/default/nix-cache-info 2>/dev/null) || true
        HTTP_MR=$($CURL -s -o /dev/null -w '%{http_code}' http://127.0.0.1:15002/default/nix-cache-info 2>/dev/null) || true
        if [ "$HTTP_UP" = "200" ] && [ "$HTTP_MR" = "200" ]; then break; fi
        sleep 1
      done
      test "$HTTP_UP" = "200" || { echo "FAIL: upstream not responding"; FAIL=1; }
      test "$HTTP_MR" = "200" || { echo "FAIL: mirror not responding"; FAIL=1; }

      # Get auth for upstream
      RESP_UP=$(echo '{"action":"create","views":["default"],"permissions":["read","build"]}' | \
        $SOCAT - UNIX-CONNECT:/tmp/run/upstream/bootstrap.sock)
      TOKEN_UP=$(echo "$RESP_UP" | $JQ -r '.data.token // empty')
      JWT_UP=$($CURL -s -X POST -H "Authorization: Bearer $TOKEN_UP" \
        -H "Content-Type: application/x-www-form-urlencoded" \
        -d "grant_type=client_credentials" \
        http://127.0.0.1:15001/oauth2/token | $JQ -r '.access_token // empty')

      # Get auth for mirror
      RESP_MR=$(echo '{"action":"create","views":["default"],"permissions":["read","build"]}' | \
        $SOCAT - UNIX-CONNECT:/tmp/run/mirror/bootstrap.sock)
      TOKEN_MR=$(echo "$RESP_MR" | $JQ -r '.data.token // empty')
      JWT_MR=$($CURL -s -X POST -H "Authorization: Bearer $TOKEN_MR" \
        -H "Content-Type: application/x-www-form-urlencoded" \
        -d "grant_type=client_credentials" \
        http://127.0.0.1:15002/oauth2/token | $JQ -r '.access_token // empty')

      echo "==> Verify upstream has packages"
      QM_UP=$($CURL -s -X POST -H "Authorization: Bearer $JWT_UP" \
        -H "Content-Type: application/json" \
        -d '{"paths":["/tmp/upstream/store/mirrortest0000000000000000000001-mirror-pkg-1"]}' \
        http://127.0.0.1:15001/default/query-missing)
      UP_MISSING=$(echo "$QM_UP" | $JQ '.missing | length')
      echo "Upstream missing: $UP_MISSING"

      echo "==> Verify mirror is initially empty"
      QM_MR=$($CURL -s -X POST -H "Authorization: Bearer $JWT_MR" \
        -H "Content-Type: application/json" \
        -d '{"paths":["/tmp/mirror/store/mirrortest0000000000000000000001-mirror-pkg-1"]}' \
        http://127.0.0.1:15002/default/query-missing)
      MR_MISSING=$(echo "$QM_MR" | $JQ '.missing | length')
      echo "Mirror missing: $MR_MISSING"

      echo "==> Mirror comparison: upstream=$UP_MISSING, mirror=$MR_MISSING"
      test "$UP_MISSING" = "0" || {
        echo "FAIL: upstream should contain mirror package"
        FAIL=1
      }
      test "$MR_MISSING" = "1" || {
        echo "FAIL: empty mirror should miss mirror package"
        FAIL=1
      }

      kill -9 $UPSTREAM_PID $MIRROR_PID 2>/dev/null || true
      wait $UPSTREAM_PID $MIRROR_PID 2>/dev/null || true

      if [ "$FAIL" -ne 0 ]; then
        echo "==> multi-registry-mirror FAILED"
        exit 1
      fi
      echo "==> multi-registry-mirror passed"
}
