# Branch tracking mode VM test.
# Embedded by tests/vm/apm/tracking.nix after fixture preamble and store path exports.

run_tracking_branch() {
  echo "==> Test: branch tracking follows selected branch"

  APM_STORE_LOG_PREFIX="branch"

  publish_branch_version() {
    version="$1"
    store_path="$2"
    publish_vm_package "$store_path" \
      --name branch-tool \
      --version "$version" \
      --description "Branch tracking workflow tool" \
      --license MIT \
      --maintainer tracking@example.invalid \
      --registry branch-reg \
      --no-commit
    $APR cache generate \
      --registry branch-reg \
      --output /tmp/branch-cache \
      --cache-url http://127.0.0.1:18104 \
      --priority 44 \
      --no-commit
    git -C "$REG_DIR" add -A
    git -C "$REG_DIR" commit -m "release: branch-tool $version"
  }

  TOOL_V1_STORE="$BRANCH_TOOL_V1"
  TOOL_V1_DEP_STORE="$BRANCH_LEAF_V1"
  TOOL_V2_STORE="$BRANCH_TOOL_V2"
  TOOL_V2_DEP_STORE="$BRANCH_LEAF_V2"
  TOOL_V9_STORE="$BRANCH_TOOL_V9"
  TOOL_V9_DEP_STORE="$BRANCH_LEAF_V9"
  TOOL_V1_HASH=$(basename "$TOOL_V1_STORE" | cut -d- -f1)
  TOOL_V1_DEP_HASH=$(basename "$TOOL_V1_DEP_STORE" | cut -d- -f1)
  TOOL_V2_HASH=$(basename "$TOOL_V2_STORE" | cut -d- -f1)
  TOOL_V2_DEP_HASH=$(basename "$TOOL_V2_DEP_STORE" | cut -d- -f1)
  TOOL_V9_HASH=$(basename "$TOOL_V9_STORE" | cut -d- -f1)
  TOOL_V9_DEP_HASH=$(basename "$TOOL_V9_DEP_STORE" | cut -d- -f1)

  nix-store -q --references "$TOOL_V1_STORE" > /tmp/branch-v1-refs.out
  assert_file_contains /tmp/branch-v1-refs.out "$TOOL_V1_DEP_STORE" \
    "branch-tool v1 root has a real dependency closure"
  nix-store -q --references "$TOOL_V2_STORE" > /tmp/branch-v2-refs.out
  assert_file_contains /tmp/branch-v2-refs.out "$TOOL_V2_DEP_STORE" \
    "branch-tool v2 root has a real dependency closure"
  nix-store -q --references "$TOOL_V9_STORE" > /tmp/branch-v9-refs.out
  assert_file_contains /tmp/branch-v9-refs.out "$TOOL_V9_DEP_STORE" \
    "branch-tool default-branch root has a real dependency closure"

  create_publish_registry branch-reg
  REG_DIR="$REG_STORAGE/branch-reg"
  DEFAULT_BRANCH=$(git -C "$REG_DIR" symbolic-ref --short HEAD)
  git init --bare --object-format=sha256 /tmp/branch-origin.git
  git -C /tmp/branch-origin.git symbolic-ref HEAD "refs/heads/$DEFAULT_BRANCH"
  git -C "$REG_DIR" remote add origin /tmp/branch-origin.git
  git -C "$REG_DIR" push origin "$DEFAULT_BRANCH"

  $APR branch create release --registry branch-reg
  $APR branch switch release --registry branch-reg
  publish_branch_version 1.0.0 "$TOOL_V1_STORE"
  assert_file_exists "/tmp/branch-cache/$TOOL_V1_HASH.narinfo" \
    "static cache has branch-tool release v1 narinfo"
  assert_file_exists "/tmp/branch-cache/$TOOL_V1_DEP_HASH.narinfo" \
    "static cache has branch-tool release v1 dependency narinfo"
  git -C "$REG_DIR" push origin release

  $APR branch switch "$DEFAULT_BRANCH" --registry branch-reg
  publish_branch_version 9.0.0 "$TOOL_V9_STORE"
  assert_file_exists "/tmp/branch-cache/$TOOL_V9_HASH.narinfo" \
    "static cache has default branch distraction narinfo"
  assert_file_exists "/tmp/branch-cache/$TOOL_V9_DEP_HASH.narinfo" \
    "static cache has default branch distraction dependency narinfo"
  git -C "$REG_DIR" push origin "$DEFAULT_BRANCH"

  $IP link set lo up || true
  $IP addr add 127.0.0.1/8 dev lo 2>/dev/null || true

  PYTHONUNBUFFERED=1 python3 -m http.server 18104 --bind 127.0.0.1 \
    --directory /tmp/branch-cache > /tmp/branch-cache-http.log 2>&1 &
  CACHE_PID=$!
  for _i in 1 2 3 4 5 6 7 8 9 10; do
    if curl -sf http://127.0.0.1:18104/nix-cache-info >/dev/null; then
      break
    fi
    sleep 1
  done
  if curl -sf http://127.0.0.1:18104/nix-cache-info >/dev/null; then
    pass "branch static cache HTTP server started"
  else
    cat /tmp/branch-cache-http.log || true
    fail "branch static cache HTTP server started"
  fi

  export HOME=/tmp/branch-consumer
  export USER=branchuser
  mkdir -p "$HOME"
  APM_CONFIG="$HOME/.config/apm"

  $APM registry add --no-verify file:///tmp/branch-origin.git \
    --name branch-reg \
    --branch release > /tmp/branch-add.out 2>&1 || {
    cat /tmp/branch-add.out
    fail "apm registry add syncs selected branch"
  }
  cat /tmp/branch-add.out
  CONFIG_FILE="$APM_CONFIG/registries.d/branch-reg.toml"
  assert_file_contains "$CONFIG_FILE" 'branch = "release"' \
    "config has branch = release"
  assert_cmd_output_contains "$APR list" "branch:release" \
    "apr list shows branch tracking mode"

  $APM search branch-tool --registry branch-reg > /tmp/branch-search-v1.out 2>&1 || {
    cat /tmp/branch-search-v1.out
    fail "apm search sees selected branch package"
  }
  assert_file_contains /tmp/branch-search-v1.out "1.0.0" \
    "branch tracking initial sync exposes release v1"
  assert_file_not_contains /tmp/branch-search-v1.out "9.0.0" \
    "branch tracking does not expose default branch package"

  mount -o remount,rw / || true
  delete_store_path "$TOOL_V1_STORE" "branch-tool-v1"
  delete_store_path "$TOOL_V1_DEP_STORE" "branch-tool-v1-dep"
  rm -rf "$HOME/.cache/apm"
  mkdir -p "$HOME/.cache/apm"

  $APM install branch-tool --registry branch-reg --yes \
    > /tmp/branch-install-v1.out 2>&1 || {
    cat /tmp/branch-install-v1.out
    fail "apm install downloads selected branch v1"
  }
  cat /tmp/branch-install-v1.out
  assert_file_contains /tmp/branch-install-v1.out "Downloading 2 NAR" \
    "apm install downloads branch v1 closure"
  assert_store_valid "$TOOL_V1_STORE" "branch-tool v1"
  assert_store_valid "$TOOL_V1_DEP_STORE" "branch-tool v1 dependency"
  PROFILE_TOOL="/var/lib/profiles/per-user/$USER/current/bin/branch-tool"
  "$PROFILE_TOOL" > /tmp/branch-run-v1.out
  assert_file_contains /tmp/branch-run-v1.out \
    "^branch-tool 1.0.0 via branch-tool-leaf 1.0.0$" \
    "installed branch v1 tool executes through dependency"

  export HOME=/tmp
  APM_CONFIG="$HOME/.config/apm"
  $APR branch switch release --registry branch-reg
  publish_branch_version 2.0.0 "$TOOL_V2_STORE"
  assert_file_exists "/tmp/branch-cache/$TOOL_V2_HASH.narinfo" \
    "static cache has branch-tool release v2 narinfo"
  assert_file_exists "/tmp/branch-cache/$TOOL_V2_DEP_HASH.narinfo" \
    "static cache has branch-tool release v2 dependency narinfo"
  git -C "$REG_DIR" push origin release

  export HOME=/tmp/branch-consumer
  export USER=branchuser
  APM_CONFIG="$HOME/.config/apm"
  delete_store_path "$TOOL_V2_STORE" "branch-tool-v2"
  delete_store_path "$TOOL_V2_DEP_STORE" "branch-tool-v2-dep"
  rm -rf "$HOME/.cache/apm"
  mkdir -p "$HOME/.cache/apm"

  $APM update --registry branch-reg > /tmp/branch-update-v2.out 2>&1 || {
    cat /tmp/branch-update-v2.out
    fail "apm update follows selected branch v2"
  }
  cat /tmp/branch-update-v2.out
  $APM list --upgradable > /tmp/branch-upgradable.out 2>&1 || {
    cat /tmp/branch-upgradable.out
    fail "apm list --upgradable sees selected branch update"
  }
  assert_file_contains /tmp/branch-upgradable.out "branch-tool" \
    "branch update names package"
  assert_file_contains /tmp/branch-upgradable.out "2.0.0" \
    "branch update shows release v2"
  assert_file_not_contains /tmp/branch-upgradable.out "9.0.0" \
    "branch update ignores default branch v9"

  $APM upgrade branch-tool --yes > /tmp/branch-upgrade.out 2>&1 || {
    cat /tmp/branch-upgrade.out
    fail "apm upgrade downloads selected branch v2"
  }
  cat /tmp/branch-upgrade.out
  assert_file_contains /tmp/branch-upgrade.out "Downloading 2 NAR" \
    "apm upgrade downloads branch v2 closure"
  assert_file_contains /tmp/branch-upgrade.out "Upgraded 1 package" \
    "apm upgrade activates branch v2"
  assert_store_valid "$TOOL_V2_STORE" "branch-tool v2"
  assert_store_valid "$TOOL_V2_DEP_STORE" "branch-tool v2 dependency"
  "$PROFILE_TOOL" > /tmp/branch-run-v2.out
  assert_file_contains /tmp/branch-run-v2.out \
    "^branch-tool 2.0.0 via branch-tool-leaf 2.0.0$" \
    "upgraded branch v2 tool executes through dependency"

  kill "$CACHE_PID" 2>/dev/null || true
  wait "$CACHE_PID" 2>/dev/null || true
  check_fail
}
