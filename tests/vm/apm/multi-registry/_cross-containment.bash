# Multi-registry cross-containment VM test.
# Embedded by tests/vm/apm/multi_registry.nix after _common.bash.

run_multi_registry_cross_containment() {
      $IP link set lo up || true
      $IP addr add 127.0.0.1/8 dev lo 2>/dev/null || true

      FAIL=0

      # --- Registry A (sysroot provider, port 15001) ---
      mkdir -p /tmp/reg-a/var/nix/db /tmp/reg-a/store /tmp/reg-a/meta /tmp/run/reg-a
      init_store_db "/tmp/reg-a"

      LIBZ="/tmp/reg-a/store/zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz-libz-1.0"
      mkdir -p "$LIBZ/lib"
      echo "libz.so.1 stub" > "$LIBZ/lib/libz.so.1"
      $SQLITE /tmp/reg-a/var/nix/db/db.sqlite \
        "INSERT INTO ValidPaths (path, hash, registrationTime, narSize, ultimate, sigs) VALUES ('$LIBZ', 'sha256:zzzz', 1000000, 4096, 1, '''');"
      LIBZ_HASH=$(basename "$LIBZ" | cut -d- -f1)
      mkdir -p /tmp/reg-a/gcroots/default/bin
      ln -sfn "$LIBZ" "/tmp/reg-a/gcroots/default/bin/$LIBZ_HASH"

      cat > /tmp/reg-a-config.toml << 'CFGEOF'
      listen = "127.0.0.1:15001"
      [[views]]
      name = "default"
      anonymous_read = true
      [bootstrap]
      socket = "/tmp/run/reg-a/bootstrap.sock"
      socket_group = "root"
CFGEOF
      AOS_ROOT=/tmp/reg-a $AOS serve --config /tmp/reg-a-config.toml &
      REG_A_PID=$!

      # --- Registry B (package provider, port 15002) ---
      mkdir -p /tmp/reg-b/var/nix/db /tmp/reg-b/store /tmp/reg-b/meta /tmp/run/reg-b
      init_store_db "/tmp/reg-b"

      # Same libz hash in registry B
      LIBZ_B="/tmp/reg-b/store/zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz-libz-1.0"
      mkdir -p "$LIBZ_B/lib"
      echo "libz.so.1 stub" > "$LIBZ_B/lib/libz.so.1"
      $SQLITE /tmp/reg-b/var/nix/db/db.sqlite \
        "INSERT INTO ValidPaths (path, hash, registrationTime, narSize, ultimate, sigs) VALUES ('$LIBZ_B', 'sha256:zzzz', 1000000, 4096, 1, '''');"
      LIBZ_B_HASH=$(basename "$LIBZ_B" | cut -d- -f1)
      mkdir -p /tmp/reg-b/gcroots/default/bin
      ln -sfn "$LIBZ_B" "/tmp/reg-b/gcroots/default/bin/$LIBZ_B_HASH"

      PKG="/tmp/reg-b/store/pppppppppppppppppppppppppppppppppp-mypkg-1.0"
      mkdir -p "$PKG/bin"
      echo '#!/bin/sh' > "$PKG/bin/mypkg"
      echo 'echo "mypkg works"' >> "$PKG/bin/mypkg"
      chmod +x "$PKG/bin/mypkg"
      $SQLITE /tmp/reg-b/var/nix/db/db.sqlite \
        "INSERT INTO ValidPaths (path, hash, registrationTime, narSize, ultimate, sigs) VALUES ('$PKG', 'sha256:pppp', 1000000, 2048, 1, '''');"
      PKG_HASH=$(basename "$PKG" | cut -d- -f1)
      ln -sfn "$PKG" "/tmp/reg-b/gcroots/default/bin/$PKG_HASH"

      cat > /tmp/reg-b-config.toml << 'CFGEOF'
      listen = "127.0.0.1:15002"
      [[views]]
      name = "default"
      anonymous_read = true
      [bootstrap]
      socket = "/tmp/run/reg-b/bootstrap.sock"
      socket_group = "root"
CFGEOF
      AOS_ROOT=/tmp/reg-b $AOS serve --config /tmp/reg-b-config.toml &
      REG_B_PID=$!

      for _i in 1 2 3 4 5 6 7 8 9 10; do
        HTTP_A=$($CURL -s -o /dev/null -w '%{http_code}' http://127.0.0.1:15001/default/nix-cache-info 2>/dev/null) || true
        HTTP_B=$($CURL -s -o /dev/null -w '%{http_code}' http://127.0.0.1:15002/default/nix-cache-info 2>/dev/null) || true
        if [ "$HTTP_A" = "200" ] && [ "$HTTP_B" = "200" ]; then break; fi
        sleep 1
      done
      test "$HTTP_A" = "200" || { echo "FAIL: registry A not up"; FAIL=1; }
      test "$HTTP_B" = "200" || { echo "FAIL: registry B not up"; FAIL=1; }

      echo "==> Cross-containment: checking libz in both registries"
      HASH_Z="zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"
      HTTP_Z_A=$($CURL -s -o /dev/null -w '%{http_code}' \
        "http://127.0.0.1:15001/default/$HASH_Z.narinfo")
      HTTP_Z_B=$($CURL -s -o /dev/null -w '%{http_code}' \
        "http://127.0.0.1:15002/default/$HASH_Z.narinfo")
      echo "Registry A libz: HTTP $HTTP_Z_A"
      echo "Registry B libz: HTTP $HTTP_Z_B"
      test "$HTTP_Z_A" = "200" || {
        echo "FAIL: registry A should serve shared libz narinfo"
        FAIL=1
      }
      test "$HTTP_Z_B" = "200" || {
        echo "FAIL: registry B should serve shared libz narinfo"
        FAIL=1
      }

      HASH_P="pppppppppppppppppppppppppppppppppp"
      HTTP_P=$($CURL -s -o /dev/null -w '%{http_code}' \
        "http://127.0.0.1:15002/default/$HASH_P.narinfo")
      echo "Registry B mypkg: HTTP $HTTP_P"
      test "$HTTP_P" = "200" || {
        echo "FAIL: registry B should serve package narinfo"
        FAIL=1
      }

      kill -9 $REG_A_PID $REG_B_PID 2>/dev/null || true
      wait $REG_A_PID $REG_B_PID 2>/dev/null || true

      if [ "$FAIL" -ne 0 ]; then
        echo "==> multi-registry-cross-containment FAILED"
        exit 1
      fi
      echo "==> multi-registry-cross-containment passed"
}
