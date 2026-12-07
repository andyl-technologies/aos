# pkgs/tools/aos/_tests.nix — Integration tests for the aos CLI and cache server
#
# Prefixed with _ so discoverPackages skips it (not a package).
# Called from aos.nix via: import ./_tests.nix { inherit testing self pkgs; }
{
  testing,
  self,
  pkgs,
}: let
  # Shared preamble for server tests: bring up loopback, create mock Nix DB,
  # write server config, start aos serve in background.
  serverPreamble = ''
    # Bring up loopback interface (needed for 127.0.0.1 binding)
    ${pkgs.iproute2}/sbin/ip link set lo up || true
    ${pkgs.iproute2}/sbin/ip addr add 127.0.0.1/8 dev lo 2>/dev/null || true

    # Use /tmp (tmpfs, writable) for all server state.
    # The rootfs is mounted read-only so /run and other paths on the
    # root filesystem are not writable.
    echo "==> Setting up test environment"
    export AOS_ROOT=/tmp/aos
    mkdir -p $AOS_ROOT/var/nix/db
    mkdir -p $AOS_ROOT/store
    mkdir -p $AOS_ROOT/meta
    mkdir -p /tmp/run/aos

    # Create a minimal SQLite DB matching the Nix schema
    echo "==> Creating mock Nix store DB"
    ${pkgs.sqlite}/bin/sqlite3 $AOS_ROOT/var/nix/db/db.sqlite << 'SQL'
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
    chmod 666 $AOS_ROOT/var/nix/db/db.sqlite
    chmod 777 $AOS_ROOT/var/nix/db
    echo "==> Test environment ready"
  '';

  # Common rootfsDeps for server tests
  serverDeps = [
    self
    pkgs.curl
    pkgs.coreutils
    pkgs.socat
    pkgs.jq
    pkgs.sqlite
    pkgs.iproute2
    pkgs.grep
  ];
in {
  # ---------------------------------------------------------------------------
  # CLI basics
  # ---------------------------------------------------------------------------

  help = testing.mkVMTest {
    name = "aos-help";
    rootfsDeps = [self];
    memory = 1024;
    testScript = ''
      echo "==> Testing aos --help"
      ${self}/bin/aos --help
      echo "==> aos --help passed"
    '';
  };

  version = testing.mkVMTest {
    name = "aos-describe";
    rootfsDeps = [
      self
      pkgs.git
    ];
    testScript = ''
      mkdir -p /tmp/proj
      printf '{}\n' > /tmp/proj/default.nix
      export AOS_ROOT=/tmp/proj
      echo "==> Testing aos describe"
      ${self}/bin/aos describe
      echo "==> aos describe passed"
    '';
  };

  fmt-check = testing.mkVMTest {
    name = "aos-fmt-check";
    rootfsDeps = [
      self
    ];
    testScript = ''
      mkdir -p /tmp/proj
      printf '{}\n' > /tmp/proj/default.nix
      export AOS_ROOT=/tmp/proj
      cat > /tmp/proj/test.nix << 'EOF'
      {pkgs}: pkgs.hello
      EOF

      echo "==> Testing aos fmt --check on valid file"
      ${self}/bin/aos fmt --check /tmp/proj/test.nix
      echo "==> aos fmt --check passed"
    '';
  };

  host-apr-apm-command-surface = let
    imageFixtures = import ../../../tests/vm/apm/image-fixtures.nix {inherit pkgs;};

    hostAprApmCommandSurfaceDeps = [
      imageFixtures.imageQcow2
      self
      pkgs.bash
      pkgs.coreutils
      pkgs.findutils
      pkgs.git
      pkgs.grep
      pkgs.jq
      pkgs.nix
      pkgs.openssh
      pkgs.python3
      pkgs.zstd
    ];
  in
    pkgs.mkDerivation {
      pname = "aos-host-apr-apm-command-surface";
      version = "0";
      src = null;

      buildDeps = hostAprApmCommandSurfaceDeps;

      phases = [
        {
          name = "check";
          script = ''
            export AOS_SELF_PKG="${self}"
            export AOS_RUNTIME_SHELL="${pkgs.runtimeShell}"
            export AOS_BASH_PKG="${pkgs.bash}"
            export AOS_COREUTILS_PKG="${pkgs.coreutils}"
            export AOS_FINDUTILS_PKG="${pkgs.findutils}"
            export AOS_GIT_PKG="${pkgs.git}"
            export AOS_GREP_PKG="${pkgs.grep}"
            export AOS_JQ_PKG="${pkgs.jq}"
            export AOS_NIX_PKG="${pkgs.nix}"
            export AOS_OPENSSH_PKG="${pkgs.openssh}"
            export AOS_PYTHON3_PKG="${pkgs.python3}"
            export AOS_ZSTD_PKG="${pkgs.zstd}"
            export AOS_IMAGE_QCOW2_PKG="${imageFixtures.imageQcow2}"

            exec ${pkgs.bash}/bin/bash ${./tests}/host-apr-apm-command-surface.bash
          '';
        }
      ];
    };

  host-apr-key-retirement-http = pkgs.mkDerivation {
    pname = "aos-host-apr-key-retirement-http";
    version = "0";
    src = null;

    buildDeps = [
      self
      pkgs.bash
      pkgs.coreutils
      pkgs.findutils
      pkgs.git
      pkgs.grep
      pkgs.jq
      pkgs.nix
      pkgs.openssh
      pkgs.python3
      pkgs.zstd
    ];

    phases = [
      {
        name = "check";
        script = ''
          export AOS_SELF_PKG="${self}"
          export AOS_BASH_PKG="${pkgs.bash}"
          export AOS_COREUTILS_PKG="${pkgs.coreutils}"
          export AOS_FINDUTILS_PKG="${pkgs.findutils}"
          export AOS_GIT_PKG="${pkgs.git}"
          export AOS_GREP_PKG="${pkgs.grep}"
          export AOS_JQ_PKG="${pkgs.jq}"
          export AOS_NIX_PKG="${pkgs.nix}"
          export AOS_OPENSSH_PKG="${pkgs.openssh}"
          export AOS_PYTHON3_PKG="${pkgs.python3}"
          export AOS_ZSTD_PKG="${pkgs.zstd}"

          exec ${pkgs.bash}/bin/bash ${./tests}/host-apr-key-retirement-http.bash
        '';
      }
    ];
  };

  # ---------------------------------------------------------------------------
  # Cache server — startup, HTTP endpoints, token management
  # ---------------------------------------------------------------------------

  server-startup = testing.mkVMTest {
    name = "aos-server-startup";
    rootfsDeps = serverDeps;
    memory = 1024;
    testScript = ''
      ${serverPreamble}

      cat > /tmp/aos-config.toml << 'EOF'
      listen = "127.0.0.1:15000"

      [[views]]
      name = "test"
      anonymous_read = true

      [bootstrap]
      socket = "/tmp/run/aos/bootstrap.sock"
      socket_group = "root"
      EOF

      # Start server and verify it responds
      ${self}/bin/aos serve --config /tmp/aos-config.toml &
      SERVER_PID=$!
      sleep 2

      HTTP_CODE=$(curl -s -o /dev/null -w '%{http_code}' \
        http://127.0.0.1:15000/test/nix-cache-info)
      echo "==> nix-cache-info HTTP code: $HTTP_CODE"

      kill $SERVER_PID 2>/dev/null || true
      wait $SERVER_PID 2>/dev/null || true

      test "$HTTP_CODE" = "200" || { echo "FAIL: expected 200, got $HTTP_CODE"; exit 1; }
      echo "==> Server startup test passed"
    '';
  };

  cache-info = testing.mkVMTest {
    name = "aos-cache-info";
    rootfsDeps = serverDeps;
    memory = 1024;
    testScript = ''
      ${serverPreamble}

      cat > /tmp/aos-config.toml << 'EOF'
      listen = "127.0.0.1:15000"

      [[views]]
      name = "test"
      anonymous_read = true
      max_concurrent_builds = 2

      [bootstrap]
      socket = "/tmp/run/aos/bootstrap.sock"
      socket_group = "root"
      EOF

      # Start the server
      ${self}/bin/aos serve --config /tmp/aos-config.toml &
      SERVER_PID=$!
      sleep 2

      FAIL=0

      # Test 1: nix-cache-info returns 200 with expected fields
      echo "==> Test: nix-cache-info endpoint"
      BODY=$(curl -s http://127.0.0.1:15000/test/nix-cache-info)
      echo "$BODY"

      echo "$BODY" | grep -q "StoreDir:" || { echo "FAIL: missing StoreDir"; FAIL=1; }
      echo "$BODY" | grep -q "WantMassQuery:" || { echo "FAIL: missing WantMassQuery"; FAIL=1; }
      echo "$BODY" | grep -q "Capabilities:" || { echo "FAIL: missing Capabilities"; FAIL=1; }
      echo "$BODY" | grep -q "pack-upload" || { echo "FAIL: missing pack-upload capability"; FAIL=1; }
      echo "$BODY" | grep -q "sse-logs" || { echo "FAIL: missing sse-logs capability"; FAIL=1; }

      # Test 2: unknown view returns 404
      echo "==> Test: unknown view returns 404"
      HTTP_CODE=$(curl -s -o /dev/null -w '%{http_code}' \
        http://127.0.0.1:15000/nonexistent/nix-cache-info)
      test "$HTTP_CODE" = "404" || { echo "FAIL: expected 404, got $HTTP_CODE"; FAIL=1; }

      # Test 3: narinfo for non-existent path returns 404
      echo "==> Test: narinfo for missing path returns 404"
      HTTP_CODE=$(curl -s -o /dev/null -w '%{http_code}' \
        http://127.0.0.1:15000/test/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.narinfo)
      test "$HTTP_CODE" = "404" || { echo "FAIL: expected 404, got $HTTP_CODE"; FAIL=1; }

      # Test 4: query-missing without auth returns 401
      echo "==> Test: query-missing requires auth"
      HTTP_CODE=$(curl -s -o /dev/null -w '%{http_code}' \
        -X POST -H 'Content-Type: application/json' \
        -d '{"paths":[]}' \
        http://127.0.0.1:15000/test/query-missing)
      test "$HTTP_CODE" = "401" || { echo "FAIL: expected 401, got $HTTP_CODE"; FAIL=1; }

      # Test 5: build endpoint without auth returns 401
      echo "==> Test: build endpoint requires auth"
      HTTP_CODE=$(curl -s -o /dev/null -w '%{http_code}' \
        -X POST http://127.0.0.1:15000/test/build?drv=/nix/store/fake.drv)
      test "$HTTP_CODE" = "401" || { echo "FAIL: expected 401, got $HTTP_CODE"; FAIL=1; }

      # Test 6: oauth2 token endpoint without credentials returns 401
      echo "==> Test: token exchange requires credentials"
      HTTP_CODE=$(curl -s -o /dev/null -w '%{http_code}' \
        -X POST http://127.0.0.1:15000/oauth2/token)
      test "$HTTP_CODE" = "401" || { echo "FAIL: expected 401, got $HTTP_CODE"; FAIL=1; }

      kill $SERVER_PID 2>/dev/null || true
      wait $SERVER_PID 2>/dev/null || true

      if [ "$FAIL" -ne 0 ]; then
        echo "==> Cache protocol tests FAILED"
        exit 1
      fi
      echo "==> All cache protocol tests passed"
    '';
  };

  token-management = testing.mkVMTest {
    name = "aos-token-management";
    rootfsDeps = serverDeps;
    memory = 1024;
    testScript = ''
      ${serverPreamble}

      cat > /tmp/aos-config.toml << 'EOF'
      listen = "127.0.0.1:15000"

      [[views]]
      name = "test"
      anonymous_read = true
      max_concurrent_builds = 2

      [bootstrap]
      socket = "/tmp/run/aos/bootstrap.sock"
      socket_group = "root"
      EOF

      # Start the server
      ${self}/bin/aos serve --config /tmp/aos-config.toml &
      SERVER_PID=$!
      sleep 2

      FAIL=0

      # Test 1: Create a token via bootstrap socket
      echo "==> Test: create token via bootstrap socket"
      RESPONSE=$(echo '{"action":"create","views":["test"],"permissions":["read","build"],"comment":"integration test"}' | \
        ${pkgs.socat}/bin/socat - UNIX-CONNECT:/tmp/run/aos/bootstrap.sock)
      echo "Create response: $RESPONSE"

      TOKEN=$(echo "$RESPONSE" | ${pkgs.jq}/bin/jq -r '.data.token // empty')
      TOKEN_ID=$(echo "$RESPONSE" | ${pkgs.jq}/bin/jq -r '.data.id // empty')

      test -n "$TOKEN" || { echo "FAIL: no token in create response"; FAIL=1; }
      test -n "$TOKEN_ID" || { echo "FAIL: no token ID in create response"; FAIL=1; }
      echo "==> Token created: id=$TOKEN_ID"

      # Test 2: List tokens via bootstrap socket
      echo "==> Test: list tokens via bootstrap socket"
      LIST_RESPONSE=$(echo '{"action":"list"}' | \
        ${pkgs.socat}/bin/socat - UNIX-CONNECT:/tmp/run/aos/bootstrap.sock)
      echo "List response: $LIST_RESPONSE"

      COUNT=$(echo "$LIST_RESPONSE" | ${pkgs.jq}/bin/jq '.data.tokens | length')
      test "$COUNT" -ge 1 || { echo "FAIL: expected at least 1 token, got $COUNT"; FAIL=1; }

      # Test 3: Exchange token for JWT via oauth2 endpoint
      echo "==> Test: exchange token for JWT"
      JWT_RESPONSE=$(curl -s \
        -X POST \
        -H "Authorization: Bearer $TOKEN" \
        -H "Content-Type: application/x-www-form-urlencoded" \
        -d "grant_type=client_credentials" \
        http://127.0.0.1:15000/oauth2/token)
      echo "JWT response: $JWT_RESPONSE"

      ACCESS_TOKEN=$(echo "$JWT_RESPONSE" | ${pkgs.jq}/bin/jq -r '.access_token // empty')
      test -n "$ACCESS_TOKEN" || { echo "FAIL: no access_token in JWT response"; FAIL=1; }
      echo "==> Got JWT access token"

      # Test 4: Use JWT to call authenticated endpoint (query-missing)
      echo "==> Test: query-missing with JWT auth"
      QM_RESPONSE=$(curl -s \
        -X POST \
        -H "Authorization: Bearer $ACCESS_TOKEN" \
        -H "Content-Type: application/json" \
        -d '{"paths":["/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-fake"]}' \
        http://127.0.0.1:15000/test/query-missing)
      echo "query-missing response: $QM_RESPONSE"

      MISSING=$(echo "$QM_RESPONSE" | ${pkgs.jq}/bin/jq '.missing | length')
      test "$MISSING" -eq 1 || { echo "FAIL: expected 1 missing path, got $MISSING"; FAIL=1; }

      # Test 5: Revoke token via bootstrap socket
      echo "==> Test: revoke token via bootstrap socket"
      REVOKE_RESPONSE=$(echo "{\"action\":\"revoke\",\"token_id\":\"$TOKEN_ID\"}" | \
        ${pkgs.socat}/bin/socat - UNIX-CONNECT:/tmp/run/aos/bootstrap.sock)
      echo "Revoke response: $REVOKE_RESPONSE"

      # Test 6: Revoked token should fail JWT exchange
      echo "==> Test: revoked token rejected"
      HTTP_CODE=$(curl -s -o /dev/null -w '%{http_code}' \
        -X POST \
        -H "Authorization: Bearer $TOKEN" \
        -H "Content-Type: application/x-www-form-urlencoded" \
        -d "grant_type=client_credentials" \
        http://127.0.0.1:15000/oauth2/token)
      test "$HTTP_CODE" = "401" || { echo "FAIL: expected 401 after revoke, got $HTTP_CODE"; FAIL=1; }

      kill $SERVER_PID 2>/dev/null || true
      wait $SERVER_PID 2>/dev/null || true

      if [ "$FAIL" -ne 0 ]; then
        echo "==> Token management tests FAILED"
        exit 1
      fi
      echo "==> All token management tests passed"
    '';
  };

  auth-enforcement = testing.mkVMTest {
    name = "aos-auth-enforcement";
    rootfsDeps = serverDeps;
    memory = 1024;
    testScript = ''
      ${serverPreamble}

      # Configure two views: "public" (anon read) and "private" (no anon read)
      cat > /tmp/aos-config.toml << 'EOF'
      listen = "127.0.0.1:15000"

      [[views]]
      name = "public"
      anonymous_read = true

      [[views]]
      name = "private"
      anonymous_read = false

      [bootstrap]
      socket = "/tmp/run/aos/bootstrap.sock"
      socket_group = "root"
      EOF

      ${self}/bin/aos serve --config /tmp/aos-config.toml &
      SERVER_PID=$!
      sleep 2

      FAIL=0

      # Test 1: Public view allows anonymous cache-info
      echo "==> Test: public view anonymous read"
      HTTP_CODE=$(curl -s -o /dev/null -w '%{http_code}' \
        http://127.0.0.1:15000/public/nix-cache-info)
      test "$HTTP_CODE" = "200" || { echo "FAIL: expected 200 for public cache-info, got $HTTP_CODE"; FAIL=1; }

      # Test 2: Private view denies anonymous cache-info
      echo "==> Test: private view requires auth"
      HTTP_CODE=$(curl -s -o /dev/null -w '%{http_code}' \
        http://127.0.0.1:15000/private/nix-cache-info)
      test "$HTTP_CODE" = "401" || { echo "FAIL: expected 401 for private cache-info, got $HTTP_CODE"; FAIL=1; }

      # Test 3: Create token scoped to "public" only
      echo "==> Test: view-scoped token"
      RESPONSE=$(echo '{"action":"create","views":["public"],"permissions":["read","build"]}' | \
        ${pkgs.socat}/bin/socat - UNIX-CONNECT:/tmp/run/aos/bootstrap.sock)
      TOKEN=$(echo "$RESPONSE" | ${pkgs.jq}/bin/jq -r '.data.token // empty')

      JWT_RESPONSE=$(curl -s \
        -X POST -H "Authorization: Bearer $TOKEN" \
        -H "Content-Type: application/x-www-form-urlencoded" \
        -d "grant_type=client_credentials" \
        http://127.0.0.1:15000/oauth2/token)
      echo "JWT response: $JWT_RESPONSE"
      ACCESS_TOKEN=$(echo "$JWT_RESPONSE" | ${pkgs.jq}/bin/jq -r '.access_token // empty')
      echo "ACCESS_TOKEN length: ''${#ACCESS_TOKEN}"

      # Test 4: Token can access authorized view
      echo "==> Test: token can access authorized view"
      HTTP_CODE=$(curl -s -o /dev/null -w '%{http_code}' \
        -X POST -H "Authorization: Bearer $ACCESS_TOKEN" \
        -H "Content-Type: application/json" \
        -d '{"paths":[]}' \
        http://127.0.0.1:15000/public/query-missing)
      test "$HTTP_CODE" = "200" || { echo "FAIL: expected 200 for authorized view, got $HTTP_CODE"; FAIL=1; }

      # Test 5: Token cannot access unauthorized view
      echo "==> Test: token rejected for unauthorized view"
      HTTP_CODE=$(curl -s -o /dev/null -w '%{http_code}' \
        -X POST -H "Authorization: Bearer $ACCESS_TOKEN" \
        -H "Content-Type: application/json" \
        -d '{"paths":[]}' \
        http://127.0.0.1:15000/private/query-missing)
      test "$HTTP_CODE" = "403" || { echo "FAIL: expected 403 for unauthorized view, got $HTTP_CODE"; FAIL=1; }

      # Test 6: Create read-only token (no build permission)
      echo "==> Test: read-only token cannot upload"
      RESPONSE2=$(echo '{"action":"create","views":["public"],"permissions":["read"]}' | \
        ${pkgs.socat}/bin/socat - UNIX-CONNECT:/tmp/run/aos/bootstrap.sock)
      TOKEN2=$(echo "$RESPONSE2" | ${pkgs.jq}/bin/jq -r '.data.token // empty')

      JWT2_RESPONSE=$(curl -s \
        -X POST -H "Authorization: Bearer $TOKEN2" \
        -H "Content-Type: application/x-www-form-urlencoded" \
        -d "grant_type=client_credentials" \
        http://127.0.0.1:15000/oauth2/token)
      ACCESS_TOKEN2=$(echo "$JWT2_RESPONSE" | ${pkgs.jq}/bin/jq -r '.access_token // empty')

      HTTP_CODE=$(curl -s -o /dev/null -w '%{http_code}' \
        -X PUT -H "Authorization: Bearer $ACCESS_TOKEN2" \
        -H "Content-Type: application/octet-stream" \
        -d 'fake-nar-data' \
        http://127.0.0.1:15000/public/store/fakehash)
      test "$HTTP_CODE" = "403" || { echo "FAIL: expected 403 for read-only upload, got $HTTP_CODE"; FAIL=1; }

      kill $SERVER_PID 2>/dev/null || true
      wait $SERVER_PID 2>/dev/null || true

      if [ "$FAIL" -ne 0 ]; then
        echo "==> Auth enforcement tests FAILED"
        exit 1
      fi
      echo "==> All auth enforcement tests passed"
    '';
  };

  drain = testing.mkVMTest {
    name = "aos-drain";
    rootfsDeps = serverDeps;
    memory = 1024;
    testScript = ''
      ${serverPreamble}

      cat > /tmp/aos-config.toml << 'EOF'
      listen = "127.0.0.1:15000"

      [[views]]
      name = "test"
      anonymous_read = true

      [bootstrap]
      socket = "/tmp/run/aos/bootstrap.sock"
      socket_group = "root"
      EOF

      ${self}/bin/aos serve --config /tmp/aos-config.toml &
      SERVER_PID=$!
      sleep 2

      FAIL=0

      # Verify server is responding
      echo "==> Verify server is up"
      HTTP_CODE=$(curl -s -o /dev/null -w '%{http_code}' \
        http://127.0.0.1:15000/test/nix-cache-info)
      test "$HTTP_CODE" = "200" || { echo "FAIL: server not responding"; FAIL=1; }

      # Get a token for build requests
      RESPONSE=$(echo '{"action":"create","views":["test"],"permissions":["read","build"]}' | \
        ${pkgs.socat}/bin/socat - UNIX-CONNECT:/tmp/run/aos/bootstrap.sock)
      TOKEN=$(echo "$RESPONSE" | ${pkgs.jq}/bin/jq -r '.data.token // empty')
      JWT_RESPONSE=$(curl -s \
        -X POST -H "Authorization: Bearer $TOKEN" \
        -H "Content-Type: application/x-www-form-urlencoded" \
        -d "grant_type=client_credentials" \
        http://127.0.0.1:15000/oauth2/token)
      ACCESS_TOKEN=$(echo "$JWT_RESPONSE" | ${pkgs.jq}/bin/jq -r '.access_token // empty')

      # Send SIGTERM to trigger drain
      echo "==> Sending SIGTERM to trigger drain"
      kill -TERM $SERVER_PID || true

      # Give drain time to activate
      sleep 1

      # Build requests during drain should return 503
      echo "==> Test: build rejected during drain"
      HTTP_CODE=$(curl -s -o /dev/null -w '%{http_code}' \
        -X POST -H "Authorization: Bearer $ACCESS_TOKEN" \
        http://127.0.0.1:15000/test/build?drv=/nix/store/fake.drv)
      # Server may have already shut down (no in-flight builds to drain)
      if [ "$HTTP_CODE" = "503" ] || [ "$HTTP_CODE" = "000" ]; then
        echo "==> Drain behavior correct (HTTP $HTTP_CODE)"
      else
        echo "FAIL: expected 503 or connection refused during drain, got $HTTP_CODE"
        FAIL=1
      fi

      wait $SERVER_PID 2>/dev/null || true

      if [ "$FAIL" -ne 0 ]; then
        echo "==> Drain tests FAILED"
        exit 1
      fi
      echo "==> All drain tests passed"
    '';
  };

  # ---------------------------------------------------------------------------
  # apr origin upload → s3:// against a real SigV4 endpoint (garage)
  # ---------------------------------------------------------------------------
  # The s3:// scheme of the cache/upload backend (crates/packages/aos-nix-cache/src/
  # backend/s3.rs over crates/transfer/aos-transfer/src/protocol/s3.rs, aws-sdk-s3 with
  # a custom endpoint + forced path style) had no end-to-end coverage —
  # every other test uploads via file:// and reads via http://. This test
  # stands up a single-node garage, uploads a registry's static origin
  # surface plus a cache dir via `apr origin upload s3://...`, and reads
  # the objects back through garage's web endpoint to verify bytes.
  origin-upload-s3 = testing.mkVMTest {
    name = "aos-origin-upload-s3";
    rootfsDeps = [
      self
      pkgs.garage
      pkgs.git
      pkgs.curl
      pkgs.coreutils
      pkgs.diffutils # cmp — NOT part of coreutils
      pkgs.gawk
      pkgs.grep
      pkgs.iproute2
    ];
    memory = 2048;
    testScript = ''
      set -eu
      ${pkgs.iproute2}/sbin/ip link set lo up || true
      ${pkgs.iproute2}/sbin/ip addr add 127.0.0.1/8 dev lo 2>/dev/null || true

      export HOME=/tmp
      export GIT_AUTHOR_NAME=Test GIT_AUTHOR_EMAIL=test@test
      export GIT_COMMITTER_NAME=Test GIT_COMMITTER_EMAIL=test@test

      GARAGE=${pkgs.garage}/bin/garage
      CFG=/tmp/garage.toml

      echo "==> Starting single-node garage"
      mkdir -p /tmp/garage/meta /tmp/garage/data
      cat > "$CFG" << 'EOF'
      metadata_dir = "/tmp/garage/meta"
      data_dir = "/tmp/garage/data"
      db_engine = "sqlite"
      replication_factor = 1

      rpc_bind_addr = "127.0.0.1:3901"
      rpc_public_addr = "127.0.0.1:3901"
      rpc_secret = "1799bccfd7411eddcf9ebd316bc1f5287ad12a68094e1c6ac6abde7e6feae1ec"

      [s3_api]
      s3_region = "garage"
      api_bind_addr = "127.0.0.1:3900"
      root_domain = ".s3.garage.localhost"

      [s3_web]
      bind_addr = "127.0.0.1:3902"
      root_domain = ".web.garage.localhost"
      index = "index.html"
      EOF

      "$GARAGE" -c "$CFG" server > /tmp/garage.log 2>&1 &
      GARAGE_PID=$!

      ready=0
      for _i in $(seq 1 60); do
        if "$GARAGE" -c "$CFG" status > /tmp/garage-status.out 2>&1; then
          ready=1
          break
        fi
        sleep 1
      done
      if [ "$ready" -ne 1 ]; then
        echo "FAIL: garage did not come up"
        cat /tmp/garage.log
        exit 1
      fi

      echo "==> Single-node layout"
      NODE_ID=$("$GARAGE" -c "$CFG" node id -q 2>/dev/null | cut -d@ -f1)
      test -n "$NODE_ID" || { echo "FAIL: no garage node id"; exit 1; }
      "$GARAGE" -c "$CFG" layout assign -z dc1 -c 1G "$NODE_ID"
      "$GARAGE" -c "$CFG" layout apply --version 1

      echo "==> Bucket + key"
      "$GARAGE" -c "$CFG" key create test-key > /tmp/garage-key.out
      cat /tmp/garage-key.out
      AWS_ACCESS_KEY_ID=$(awk -F': *' '/Key ID/ {print $2}' /tmp/garage-key.out | tr -d ' ')
      AWS_SECRET_ACCESS_KEY=$(awk -F': *' '/Secret key/ {print $2}' /tmp/garage-key.out | tr -d ' ')
      test -n "$AWS_ACCESS_KEY_ID" || { echo "FAIL: no access key id"; exit 1; }
      test -n "$AWS_SECRET_ACCESS_KEY" || { echo "FAIL: no secret key"; exit 1; }
      export AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY

      "$GARAGE" -c "$CFG" bucket create test-bucket
      "$GARAGE" -c "$CFG" bucket allow --read --write --owner test-bucket --key test-key
      # Website access gives us an unauthenticated HTTP read path on :3902
      # for byte-level verification of what the SigV4 upload stored.
      "$GARAGE" -c "$CFG" bucket website --allow test-bucket

      echo "==> Registry + handmade static cache dir"
      ${self}/bin/apr create s3reg

      mkdir -p /tmp/fake-cache/nar
      printf 'StoreDir: /nix/store\nWantMassQuery: 1\nPriority: 40\n' \
        > /tmp/fake-cache/nix-cache-info
      head -c 128 /dev/zero > /tmp/fixture-cache-payload
      fixture_file_hash=$(sha256sum /tmp/fixture-cache-payload | cut -d ' ' -f1)
      fixture_nar_name="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-sha256-$fixture_file_hash.nar"
      mv /tmp/fixture-cache-payload "/tmp/fake-cache/nar/$fixture_nar_name"
      {
        printf 'StorePath: /nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-fixture-1.0\n'
        printf 'URL: nar/%s\n' "$fixture_nar_name"
        printf 'Compression: none\n'
        printf 'FileHash: sha256:%s\n' "$fixture_file_hash"
        printf 'FileSize: 128\n'
        printf 'NarHash: sha256:0000000000000000000000000000000000000000000000000000000000000000\n'
        printf 'NarSize: 128\n'
      } > /tmp/fake-cache/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.narinfo

      echo "==> apr origin upload over s3://"
      ${self}/bin/apr origin upload \
        --registry s3reg \
        --cache-dir /tmp/fake-cache \
        --upload-url s3://test-bucket/origin \
        --s3-region garage \
        --s3-endpoint http://127.0.0.1:3900 \
        2>&1 | tee /tmp/upload.out
      grep -q "Uploaded" /tmp/upload.out || { echo "FAIL: upload not confirmed"; exit 1; }

      echo "==> Read objects back through the web endpoint"
      webget() {
        curl -sf -H "Host: test-bucket.web.garage.localhost" \
          "http://127.0.0.1:3902/$1"
      }

      webget origin/HEAD > /tmp/back-HEAD
      grep -q . /tmp/back-HEAD || { echo "FAIL: HEAD empty"; exit 1; }

      webget origin/info/refs > /tmp/back-refs
      grep -q refs/heads /tmp/back-refs || { echo "FAIL: info/refs missing heads"; exit 1; }

      assert_same_bytes() {
        if ! cmp "$1" "$2"; then
          echo "FAIL: $3 bytes differ"
          echo "--- got:"; od -c "$1" | head -10
          echo "--- want:"; od -c "$2" | head -10
          exit 1
        fi
      }

      webget origin/nix-cache-info > /tmp/back-cache-info
      assert_same_bytes /tmp/back-cache-info /tmp/fake-cache/nix-cache-info nix-cache-info

      webget origin/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.narinfo > /tmp/back-narinfo
      assert_same_bytes /tmp/back-narinfo \
        /tmp/fake-cache/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.narinfo narinfo

      webget "origin/nar/$fixture_nar_name" > /tmp/back-nar
      assert_same_bytes /tmp/back-nar "/tmp/fake-cache/nar/$fixture_nar_name" NAR

      kill "$GARAGE_PID" 2>/dev/null || true
      echo "==> All s3 origin upload tests passed"
    '';
  };
}
