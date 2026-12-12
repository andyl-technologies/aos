# Default tracking mode VM test.
# Embedded by tests/vm/apm/tracking.nix after fixture preamble and store path exports.

run_tracking_default() {
  echo "==> Test: default tracking follows default branch HEAD"

  APM_STORE_LOG_PREFIX="default"

  publish_default_version() {
    version="$1"
    store_path="$2"
    publish_vm_package "$store_path" \
      --name default-tool \
      --version "$version" \
      --description "Default tracking workflow tool" \
      --license MIT \
      --maintainer tracking@example.invalid \
      --registry default-reg \
      --no-commit
    $APR cache generate \
      --registry default-reg \
      --output /tmp/default-cache \
      --cache-url http://127.0.0.1:18103 \
      --priority 45 \
      --no-commit
    git -C "$REG_DIR" add -A
    git -C "$REG_DIR" commit -m "release: default-tool $version"
  }

  TOOL_V1_STORE="$DEFAULT_TOOL_V1"
  TOOL_V1_DEP_STORE="$DEFAULT_LEAF_V1"
  TOOL_V2_STORE="$DEFAULT_TOOL_V2"
  TOOL_V2_DEP_STORE="$DEFAULT_LEAF_V2"
  TOOL_V1_HASH=$(basename "$TOOL_V1_STORE" | cut -d- -f1)
  TOOL_V1_DEP_HASH=$(basename "$TOOL_V1_DEP_STORE" | cut -d- -f1)
  TOOL_V2_HASH=$(basename "$TOOL_V2_STORE" | cut -d- -f1)
  TOOL_V2_DEP_HASH=$(basename "$TOOL_V2_DEP_STORE" | cut -d- -f1)

  nix-store -q --references "$TOOL_V1_STORE" > /tmp/default-v1-refs.out
  assert_file_contains /tmp/default-v1-refs.out "$TOOL_V1_DEP_STORE" \
    "default-tool v1 root has a real dependency closure"
  nix-store -q --references "$TOOL_V2_STORE" > /tmp/default-v2-refs.out
  assert_file_contains /tmp/default-v2-refs.out "$TOOL_V2_DEP_STORE" \
    "default-tool v2 root has a real dependency closure"

  create_publish_registry default-reg
  REG_DIR="$REG_STORAGE/default-reg"
  DEFAULT_BRANCH=$(git -C "$REG_DIR" symbolic-ref --short HEAD)
  publish_default_version 1.0.0 "$TOOL_V1_STORE"
  if git -C "$REG_DIR" tag -l | grep -q .; then
    git -C "$REG_DIR" tag -l
    fail "default tracking workflow should not create release tags"
  else
    pass "default tracking registry has no release tags"
  fi
  assert_file_exists "/tmp/default-cache/$TOOL_V1_HASH.narinfo" \
    "static cache has default-tool v1 narinfo"
  assert_file_exists "/tmp/default-cache/$TOOL_V1_DEP_HASH.narinfo" \
    "static cache has default-tool v1 dependency narinfo"

  git init --bare --object-format=sha256 /tmp/default-origin.git
  git -C /tmp/default-origin.git symbolic-ref HEAD "refs/heads/$DEFAULT_BRANCH"
  git -C "$REG_DIR" remote add origin /tmp/default-origin.git
  git -C "$REG_DIR" push origin "$DEFAULT_BRANCH"

  $IP link set lo up || true
  $IP addr add 127.0.0.1/8 dev lo 2>/dev/null || true

  PYTHONUNBUFFERED=1 python3 -m http.server 18103 --bind 127.0.0.1 \
    --directory /tmp/default-cache > /tmp/default-cache-http.log 2>&1 &
  CACHE_PID=$!
  for _i in 1 2 3 4 5 6 7 8 9 10; do
    if curl -sf http://127.0.0.1:18103/nix-cache-info >/dev/null; then
      break
    fi
    sleep 1
  done
  if curl -sf http://127.0.0.1:18103/nix-cache-info >/dev/null; then
    pass "default static cache HTTP server started"
  else
    cat /tmp/default-cache-http.log || true
    fail "default static cache HTTP server started"
  fi

  export HOME=/tmp/default-consumer
  export USER=defaultuser
  mkdir -p "$HOME"
  APM_CONFIG="$HOME/.config/apm"

  # Add registry with NO tracking flags
  $APM registry add --no-verify file:///tmp/default-origin.git --name default-reg \
    > /tmp/default-add.out 2>&1 || {
    cat /tmp/default-add.out
    fail "apm registry add syncs default branch"
  }
  cat /tmp/default-add.out

  # Verify config has NO commit/branch/tag/version fields
  CONFIG_FILE="$APM_CONFIG/registries.d/default-reg.toml"
  assert_file_exists "$CONFIG_FILE" "config file exists"

  # Check that none of the tracking fields are present
  if grep -q "^commit = " "$CONFIG_FILE" 2>/dev/null; then
    fail "config should not have commit field"
  else
    pass "config has no commit field"
  fi

  if grep -q "^branch = " "$CONFIG_FILE" 2>/dev/null; then
    fail "config should not have branch field"
  else
    pass "config has no branch field"
  fi

  if grep -q "^tag = " "$CONFIG_FILE" 2>/dev/null; then
    fail "config should not have tag field"
  else
    pass "config has no tag field"
  fi

  if grep -q "^version = " "$CONFIG_FILE" 2>/dev/null; then
    fail "config should not have version field"
  else
    pass "config has no version field"
  fi

  # Verify tracking shows as default
  assert_cmd_output_contains "$APR list" "default" \
    "apr list shows default tracking mode"

  $APM search default-tool --registry default-reg > /tmp/default-search-v1.out 2>&1 || {
    cat /tmp/default-search-v1.out
    fail "apm search sees package from default branch"
  }
  assert_file_contains /tmp/default-search-v1.out "1.0.0" \
    "default tracking initial sync exposes v1 package"

  mount -o remount,rw / || true
  delete_store_path "$TOOL_V1_STORE" "default-tool-v1"
  delete_store_path "$TOOL_V1_DEP_STORE" "default-tool-v1-dep"
  rm -rf "$HOME/.cache/apm"
  mkdir -p "$HOME/.cache/apm"

  $APM install default-tool --registry default-reg --yes \
    > /tmp/default-install-v1.out 2>&1 || {
    cat /tmp/default-install-v1.out
    fail "apm install downloads default branch v1"
  }
  cat /tmp/default-install-v1.out
  assert_file_contains /tmp/default-install-v1.out "Downloading 2 NAR" \
    "apm install downloads default v1 closure"
  assert_store_valid "$TOOL_V1_STORE" "default-tool v1"
  assert_store_valid "$TOOL_V1_DEP_STORE" "default-tool v1 dependency"
  PROFILE_TOOL="/var/lib/profiles/per-user/$USER/current/bin/default-tool"
  "$PROFILE_TOOL" > /tmp/default-run-v1.out
  assert_file_contains /tmp/default-run-v1.out \
    "^default-tool 1.0.0 via default-tool-leaf 1.0.0$" \
    "installed default v1 tool executes through dependency"

  export HOME=/tmp
  APM_CONFIG="$HOME/.config/apm"
  publish_default_version 2.0.0 "$TOOL_V2_STORE"
  assert_file_exists "/tmp/default-cache/$TOOL_V2_HASH.narinfo" \
    "static cache has default-tool v2 narinfo"
  assert_file_exists "/tmp/default-cache/$TOOL_V2_DEP_HASH.narinfo" \
    "static cache has default-tool v2 dependency narinfo"
  git -C "$REG_DIR" push origin "$DEFAULT_BRANCH"

  export HOME=/tmp/default-consumer
  export USER=defaultuser
  APM_CONFIG="$HOME/.config/apm"
  delete_store_path "$TOOL_V2_STORE" "default-tool-v2"
  delete_store_path "$TOOL_V2_DEP_STORE" "default-tool-v2-dep"
  rm -rf "$HOME/.cache/apm"
  mkdir -p "$HOME/.cache/apm"

  $APM update --registry default-reg > /tmp/default-update-v2.out 2>&1 || {
    cat /tmp/default-update-v2.out
    fail "apm update follows default branch v2"
  }
  cat /tmp/default-update-v2.out
  $APM list --upgradable > /tmp/default-upgradable.out 2>&1 || {
    cat /tmp/default-upgradable.out
    fail "apm list --upgradable sees default branch update"
  }
  assert_file_contains /tmp/default-upgradable.out "default-tool" \
    "default branch update names package"
  assert_file_contains /tmp/default-upgradable.out "2.0.0" \
    "default branch update shows v2"

  $APM upgrade default-tool --yes > /tmp/default-upgrade.out 2>&1 || {
    cat /tmp/default-upgrade.out
    fail "apm upgrade downloads default branch v2"
  }
  cat /tmp/default-upgrade.out
  assert_file_contains /tmp/default-upgrade.out "Downloading 2 NAR" \
    "apm upgrade downloads default v2 closure"
  assert_file_contains /tmp/default-upgrade.out "Upgraded 1 package" \
    "apm upgrade activates default v2"
  assert_store_valid "$TOOL_V2_STORE" "default-tool v2"
  assert_store_valid "$TOOL_V2_DEP_STORE" "default-tool v2 dependency"
  "$PROFILE_TOOL" > /tmp/default-run-v2.out
  assert_file_contains /tmp/default-run-v2.out \
    "^default-tool 2.0.0 via default-tool-leaf 2.0.0$" \
    "upgraded default v2 tool executes through dependency"

  kill "$CACHE_PID" 2>/dev/null || true
  wait "$CACHE_PID" 2>/dev/null || true
  check_fail
}
