# Version (~) tracking mode VM test.
# Embedded by tests/vm/apm/tracking.nix after fixture preamble and store path exports.

run_tracking_version_tilde() {
  echo "==> Test: version tilde tracking follows best matching tag"

  APM_STORE_LOG_PREFIX="vtilde"

  publish_vtilde_version() {
    version="$1"
    store_path="$2"
    publish_vm_package "$store_path" \
      --name vtilde-tool \
      --version "$version" \
      --description "Tilde tracking workflow tool" \
      --license MIT \
      --maintainer tracking@example.invalid \
      --registry vtilde-reg \
      --no-commit > "/tmp/vtilde-publish-$version.out" 2>&1 || {
      cat "/tmp/vtilde-publish-$version.out"
      fail "apr publish vtilde-tool $version"
      return
    }
    cat "/tmp/vtilde-publish-$version.out"
    $APR cache generate \
      --registry vtilde-reg \
      --output /tmp/vtilde-cache \
      --cache-url http://127.0.0.1:18106 \
      --priority 47 \
      --no-commit > "/tmp/vtilde-cache-generate-$version.out" 2>&1 || {
      cat "/tmp/vtilde-cache-generate-$version.out"
      fail "apr cache generate after vtilde-tool $version"
      return
    }
    cat "/tmp/vtilde-cache-generate-$version.out"
    git -C "$REG_DIR" add -A
    git -C "$REG_DIR" commit -m "release: vtilde-tool $version" \
      > "/tmp/vtilde-commit-$version.out" 2>&1 || {
      cat "/tmp/vtilde-commit-$version.out"
      fail "git commit vtilde-tool $version"
      return
    }
    cat "/tmp/vtilde-commit-$version.out"
    git -C "$REG_DIR" tag "v$version" \
      > "/tmp/vtilde-tag-$version.out" 2>&1 || {
      cat "/tmp/vtilde-tag-$version.out"
      fail "git tag v$version"
      return
    }
  }

  TOOL_100_STORE="$VTILDE_TOOL_100"
  TOOL_100_DEP_STORE="$VTILDE_LEAF_100"
  TOOL_101_STORE="$VTILDE_TOOL_101"
  TOOL_101_DEP_STORE="$VTILDE_LEAF_101"
  TOOL_102_STORE="$VTILDE_TOOL_102"
  TOOL_102_DEP_STORE="$VTILDE_LEAF_102"
  TOOL_103_STORE="$VTILDE_TOOL_103"
  TOOL_103_DEP_STORE="$VTILDE_LEAF_103"
  TOOL_110_STORE="$VTILDE_TOOL_110"
  TOOL_110_DEP_STORE="$VTILDE_LEAF_110"
  TOOL_111_STORE="$VTILDE_TOOL_111"
  TOOL_111_DEP_STORE="$VTILDE_LEAF_111"
  TOOL_102_HASH=$(basename "$TOOL_102_STORE" | cut -d- -f1)
  TOOL_102_DEP_HASH=$(basename "$TOOL_102_DEP_STORE" | cut -d- -f1)
  TOOL_103_HASH=$(basename "$TOOL_103_STORE" | cut -d- -f1)
  TOOL_103_DEP_HASH=$(basename "$TOOL_103_DEP_STORE" | cut -d- -f1)
  TOOL_110_HASH=$(basename "$TOOL_110_STORE" | cut -d- -f1)
  TOOL_110_DEP_HASH=$(basename "$TOOL_110_DEP_STORE" | cut -d- -f1)
  TOOL_111_HASH=$(basename "$TOOL_111_STORE" | cut -d- -f1)
  TOOL_111_DEP_HASH=$(basename "$TOOL_111_DEP_STORE" | cut -d- -f1)

  nix-store -q --references "$TOOL_102_STORE" > /tmp/vtilde-102-refs.out
  assert_file_contains /tmp/vtilde-102-refs.out "$TOOL_102_DEP_STORE" \
    "vtilde-tool 1.0.2 root has a real dependency closure"
  nix-store -q --references "$TOOL_103_STORE" > /tmp/vtilde-103-refs.out
  assert_file_contains /tmp/vtilde-103-refs.out "$TOOL_103_DEP_STORE" \
    "vtilde-tool 1.0.3 root has a real dependency closure"
  nix-store -q --references "$TOOL_111_STORE" > /tmp/vtilde-111-refs.out
  assert_file_contains /tmp/vtilde-111-refs.out "$TOOL_111_DEP_STORE" \
    "out-of-range vtilde-tool 1.1.1 root has a real dependency closure"

  create_publish_registry vtilde-reg
  REG_DIR="$REG_STORAGE/vtilde-reg"
  DEFAULT_BRANCH=$(git -C "$REG_DIR" symbolic-ref --short HEAD)
  publish_vtilde_version 1.0.0 "$TOOL_100_STORE"
  publish_vtilde_version 1.0.1 "$TOOL_101_STORE"
  publish_vtilde_version 1.0.2 "$TOOL_102_STORE"
  publish_vtilde_version 1.1.0 "$TOOL_110_STORE"
  assert_file_exists "/tmp/vtilde-cache/$TOOL_102_HASH.narinfo" \
    "static cache has vtilde-tool 1.0.2 narinfo"
  assert_file_exists "/tmp/vtilde-cache/$TOOL_102_DEP_HASH.narinfo" \
    "static cache has vtilde-tool 1.0.2 dependency narinfo"
  assert_file_exists "/tmp/vtilde-cache/$TOOL_110_HASH.narinfo" \
    "static cache has out-of-range 1.1.0 narinfo"
  assert_file_exists "/tmp/vtilde-cache/$TOOL_110_DEP_HASH.narinfo" \
    "static cache has out-of-range 1.1.0 dependency narinfo"

  git init --bare --object-format=sha256 /tmp/vtilde-origin.git
  git -C /tmp/vtilde-origin.git symbolic-ref HEAD "refs/heads/$DEFAULT_BRANCH"
  git -C "$REG_DIR" remote add origin /tmp/vtilde-origin.git
  git -C "$REG_DIR" push origin "$DEFAULT_BRANCH"
  git -C "$REG_DIR" push origin --tags

  $IP link set lo up || true
  $IP addr add 127.0.0.1/8 dev lo 2>/dev/null || true

  PYTHONUNBUFFERED=1 python3 -m http.server 18106 --bind 127.0.0.1 \
    --directory /tmp/vtilde-cache > /tmp/vtilde-cache-http.log 2>&1 &
  CACHE_PID=$!
  for _i in 1 2 3 4 5 6 7 8 9 10; do
    if curl -sf http://127.0.0.1:18106/nix-cache-info >/dev/null; then
      break
    fi
    sleep 1
  done
  if curl -sf http://127.0.0.1:18106/nix-cache-info >/dev/null; then
    pass "vtilde static cache HTTP server started"
  else
    cat /tmp/vtilde-cache-http.log || true
    fail "vtilde static cache HTTP server started"
  fi

  export HOME=/tmp/vtilde-consumer
  export USER=vtildeuser
  mkdir -p "$HOME"
  APM_CONFIG="$HOME/.config/apm"

  $APM registry add --no-verify file:///tmp/vtilde-origin.git \
    --name vtilde-reg \
    --version "~1.0" > /tmp/vtilde-add.out 2>&1 || {
    cat /tmp/vtilde-add.out
    fail "apm registry add resolves best initial tilde tag"
  }
  cat /tmp/vtilde-add.out
  CONFIG_FILE="$APM_CONFIG/registries.d/vtilde-reg.toml"
  assert_file_contains "$CONFIG_FILE" 'version = "~1.0"' \
    "config has version = ~1.0"
  assert_cmd_output_contains "$APR list" "version:~1.0" \
    "apr list shows version tracking mode"

  $APM search vtilde-tool --registry vtilde-reg > /tmp/vtilde-search-initial.out 2>&1 || {
    cat /tmp/vtilde-search-initial.out
    fail "apm search sees initial best tilde package"
  }
  assert_file_contains /tmp/vtilde-search-initial.out "1.0.2" \
    "tilde tracking selects initial best 1.0.x tag"
  assert_file_not_contains /tmp/vtilde-search-initial.out "1.1.0" \
    "tilde tracking ignores initial out-of-range 1.1.0 tag"

  mount -o remount,rw / || true
  delete_store_path "$TOOL_102_STORE" "vtilde-tool-1.0.2"
  delete_store_path "$TOOL_102_DEP_STORE" "vtilde-tool-1.0.2-dep"
  rm -rf "$HOME/.cache/apm"
  mkdir -p "$HOME/.cache/apm"

  $APM install vtilde-tool --registry vtilde-reg --yes \
    > /tmp/vtilde-install.out 2>&1 || {
    cat /tmp/vtilde-install.out
    fail "apm install downloads initial best tilde package"
  }
  cat /tmp/vtilde-install.out
  assert_file_contains /tmp/vtilde-install.out "Downloading 2 NAR" \
    "apm install downloads initial tilde closure"
  assert_store_valid "$TOOL_102_STORE" "vtilde-tool 1.0.2"
  assert_store_valid "$TOOL_102_DEP_STORE" "vtilde-tool 1.0.2 dependency"
  PROFILE="/var/lib/profiles/per-user/$USER"
  assert_file_not_exists "$PROFILE/meta/$TOOL_110_HASH.json" \
    "initial tilde install does not record out-of-range 1.1.0 metadata"
  if [ -L "$PROFILE/current/usr/$TOOL_110_HASH" ]; then
    fail "initial tilde install should not root out-of-range 1.1.0"
  else
    pass "initial tilde install does not root out-of-range 1.1.0"
  fi
  PROFILE_TOOL="/var/lib/profiles/per-user/$USER/current/bin/vtilde-tool"
  "$PROFILE_TOOL" > /tmp/vtilde-run-initial.out
  assert_file_contains /tmp/vtilde-run-initial.out \
    "^vtilde-tool 1.0.2 via vtilde-tool-leaf 1.0.2$" \
    "installed initial tilde tool executes through dependency"

  export HOME=/tmp
  APM_CONFIG="$HOME/.config/apm"
  git -C "$REG_DIR" checkout -b maintenance-1.0 v1.0.2
  publish_vtilde_version 1.0.3 "$TOOL_103_STORE"
  git -C "$REG_DIR" checkout "$DEFAULT_BRANCH"
  publish_vtilde_version 1.1.1 "$TOOL_111_STORE"
  assert_file_exists "/tmp/vtilde-cache/$TOOL_103_HASH.narinfo" \
    "static cache has in-range vtilde-tool 1.0.3 narinfo"
  assert_file_exists "/tmp/vtilde-cache/$TOOL_103_DEP_HASH.narinfo" \
    "static cache has in-range vtilde-tool 1.0.3 dependency narinfo"
  assert_file_exists "/tmp/vtilde-cache/$TOOL_111_HASH.narinfo" \
    "static cache has out-of-range vtilde-tool 1.1.1 narinfo"
  assert_file_exists "/tmp/vtilde-cache/$TOOL_111_DEP_HASH.narinfo" \
    "static cache has out-of-range vtilde-tool 1.1.1 dependency narinfo"
  git -C "$REG_DIR" push origin "$DEFAULT_BRANCH"
  git -C "$REG_DIR" push origin maintenance-1.0
  git -C "$REG_DIR" push origin --tags

  export HOME=/tmp/vtilde-consumer
  export USER=vtildeuser
  APM_CONFIG="$HOME/.config/apm"
  delete_store_path "$TOOL_103_STORE" "vtilde-tool-1.0.3"
  delete_store_path "$TOOL_103_DEP_STORE" "vtilde-tool-1.0.3-dep"
  delete_store_path "$TOOL_111_STORE" "vtilde-tool-1.1.1"
  delete_store_path "$TOOL_111_DEP_STORE" "vtilde-tool-1.1.1-dep"
  rm -rf "$HOME/.cache/apm"
  mkdir -p "$HOME/.cache/apm"

  $APM update --registry vtilde-reg > /tmp/vtilde-update.out 2>&1 || {
    cat /tmp/vtilde-update.out
    fail "apm update advances to best in-range tilde tag"
  }
  cat /tmp/vtilde-update.out
  $APM list --upgradable > /tmp/vtilde-upgradable.out 2>&1 || {
    cat /tmp/vtilde-upgradable.out
    fail "apm list --upgradable sees in-range tilde update"
  }
  assert_file_contains /tmp/vtilde-upgradable.out "vtilde-tool" \
    "tilde update names package"
  assert_file_contains /tmp/vtilde-upgradable.out "1.0.3" \
    "tilde update shows best in-range 1.0.3"
  assert_file_not_contains /tmp/vtilde-upgradable.out "1.1.1" \
    "tilde update ignores out-of-range 1.1.1"

  $APM upgrade vtilde-tool --yes > /tmp/vtilde-upgrade.out 2>&1 || {
    cat /tmp/vtilde-upgrade.out
    fail "apm upgrade downloads in-range tilde update"
  }
  cat /tmp/vtilde-upgrade.out
  assert_file_contains /tmp/vtilde-upgrade.out "vtilde-tool (1.0.2 -> 1.0.3)" \
    "tilde upgrade plans in-range update"
  assert_file_not_contains /tmp/vtilde-upgrade.out "1.1.1" \
    "tilde upgrade does not plan out-of-range update"
  assert_file_contains /tmp/vtilde-upgrade.out "Downloading 2 NAR" \
    "tilde upgrade downloads in-range closure"
  assert_store_valid "$TOOL_103_STORE" "vtilde-tool 1.0.3"
  assert_store_valid "$TOOL_103_DEP_STORE" "vtilde-tool 1.0.3 dependency"
  assert_store_missing "$TOOL_111_STORE" "vtilde-tool 1.1.1"
  assert_store_missing "$TOOL_111_DEP_STORE" "vtilde-tool 1.1.1 dependency"
  "$PROFILE_TOOL" > /tmp/vtilde-run-upgraded.out
  assert_file_contains /tmp/vtilde-run-upgraded.out \
    "^vtilde-tool 1.0.3 via vtilde-tool-leaf 1.0.3$" \
    "upgraded tilde tool executes through dependency"

  kill "$CACHE_PID" 2>/dev/null || true
  wait "$CACHE_PID" 2>/dev/null || true
  check_fail
}
