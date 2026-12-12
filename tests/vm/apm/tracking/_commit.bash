# Commit tracking mode VM test.
# Embedded by tests/vm/apm/tracking.nix after fixture preamble and store path exports.

run_tracking_commit() {
  echo "==> Test: commit tracking stays pinned to selected commit"

  APM_STORE_LOG_PREFIX="commit"

  publish_commit_version() {
    version="$1"
    store_path="$2"
    publish_vm_package "$store_path" \
      --name commit-tool \
      --version "$version" \
      --description "Commit tracking workflow tool" \
      --license MIT \
      --maintainer tracking@example.invalid \
      --registry commit-reg \
      --no-commit > "/tmp/commit-publish-$version.out" 2>&1 || {
      cat "/tmp/commit-publish-$version.out"
      fail "apr publish commit-tool $version"
      return
    }
    cat "/tmp/commit-publish-$version.out"
    $APR cache generate \
      --registry commit-reg \
      --output /tmp/commit-cache \
      --cache-url http://127.0.0.1:18108 \
      --priority 49 \
      --no-commit > "/tmp/commit-cache-generate-$version.out" 2>&1 || {
      cat "/tmp/commit-cache-generate-$version.out"
      fail "apr cache generate after commit-tool $version"
      return
    }
    cat "/tmp/commit-cache-generate-$version.out"
    git -C "$REG_DIR" add -A
    git -C "$REG_DIR" commit -m "release: commit-tool $version" \
      > "/tmp/commit-commit-$version.out" 2>&1 || {
      cat "/tmp/commit-commit-$version.out"
      fail "git commit commit-tool $version"
      return
    }
    cat "/tmp/commit-commit-$version.out"
  }

  TOOL_V1_STORE="$COMMIT_TOOL_V1"
  TOOL_V1_DEP_STORE="$COMMIT_LEAF_V1"
  TOOL_V2_STORE="$COMMIT_TOOL_V2"
  TOOL_V2_DEP_STORE="$COMMIT_LEAF_V2"
  TOOL_V1_HASH=$(basename "$TOOL_V1_STORE" | cut -d- -f1)
  TOOL_V1_DEP_HASH=$(basename "$TOOL_V1_DEP_STORE" | cut -d- -f1)
  TOOL_V2_HASH=$(basename "$TOOL_V2_STORE" | cut -d- -f1)
  TOOL_V2_DEP_HASH=$(basename "$TOOL_V2_DEP_STORE" | cut -d- -f1)

  nix-store -q --references "$TOOL_V1_STORE" > /tmp/commit-v1-refs.out
  assert_file_contains /tmp/commit-v1-refs.out "$TOOL_V1_DEP_STORE" \
    "commit-tool v1 root has a real dependency closure"
  nix-store -q --references "$TOOL_V2_STORE" > /tmp/commit-v2-refs.out
  assert_file_contains /tmp/commit-v2-refs.out "$TOOL_V2_DEP_STORE" \
    "commit-tool v2 root has a real dependency closure"

  create_publish_registry commit-reg
  REG_DIR="$REG_STORAGE/commit-reg"
  DEFAULT_BRANCH=$(git -C "$REG_DIR" symbolic-ref --short HEAD)
  publish_commit_version 1.0.0 "$TOOL_V1_STORE"
  PINNED_COMMIT=$(git -C "$REG_DIR" rev-parse HEAD)
  SHORT_COMMIT=$(printf "%s" "$PINNED_COMMIT" | cut -c1-12)
  echo "Pinned commit: $PINNED_COMMIT"
  assert_file_exists "/tmp/commit-cache/$TOOL_V1_HASH.narinfo" \
    "static cache has commit-tool v1 narinfo"
  assert_file_exists "/tmp/commit-cache/$TOOL_V1_DEP_HASH.narinfo" \
    "static cache has commit-tool v1 dependency narinfo"

  publish_commit_version 2.0.0 "$TOOL_V2_STORE"
  ADVANCED_COMMIT=$(git -C "$REG_DIR" rev-parse HEAD)
  assert_file_exists "/tmp/commit-cache/$TOOL_V2_HASH.narinfo" \
    "static cache has commit-tool v2 narinfo"
  assert_file_exists "/tmp/commit-cache/$TOOL_V2_DEP_HASH.narinfo" \
    "static cache has commit-tool v2 dependency narinfo"
  if [ "$PINNED_COMMIT" = "$ADVANCED_COMMIT" ]; then
    fail "advanced commit should differ from pinned commit"
  else
    pass "registry advanced past pinned commit"
  fi

  git init --bare --object-format=sha256 /tmp/commit-origin.git
  git -C /tmp/commit-origin.git symbolic-ref HEAD "refs/heads/$DEFAULT_BRANCH"
  git -C "$REG_DIR" remote add origin /tmp/commit-origin.git
  git -C "$REG_DIR" push origin "$DEFAULT_BRANCH"

  $IP link set lo up || true
  $IP addr add 127.0.0.1/8 dev lo 2>/dev/null || true

  PYTHONUNBUFFERED=1 python3 -m http.server 18108 --bind 127.0.0.1 \
    --directory /tmp/commit-cache > /tmp/commit-cache-http.log 2>&1 &
  CACHE_PID=$!
  for _i in 1 2 3 4 5 6 7 8 9 10; do
    if curl -sf http://127.0.0.1:18108/nix-cache-info >/dev/null; then
      break
    fi
    sleep 1
  done
  if curl -sf http://127.0.0.1:18108/nix-cache-info >/dev/null; then
    pass "commit static cache HTTP server started"
  else
    cat /tmp/commit-cache-http.log || true
    fail "commit static cache HTTP server started"
  fi

  export HOME=/tmp/commit-consumer
  export USER=commituser
  mkdir -p "$HOME"
  APM_CONFIG="$HOME/.config/apm"

  $APM registry add --no-verify file:///tmp/commit-origin.git \
    --name commit-reg \
    --commit "$PINNED_COMMIT" > /tmp/commit-add.out 2>&1 || {
    cat /tmp/commit-add.out
    fail "apm registry add syncs selected commit"
  }
  cat /tmp/commit-add.out
  CONFIG_FILE="$APM_CONFIG/registries.d/commit-reg.toml"
  assert_file_contains "$CONFIG_FILE" "commit = \"$PINNED_COMMIT\"" \
    "config has exact commit pin"
  assert_cmd_output_contains "$APR list" "commit:$SHORT_COMMIT" \
    "apr list shows commit tracking mode"

  $APM search commit-tool --registry commit-reg > /tmp/commit-search-initial.out 2>&1 || {
    cat /tmp/commit-search-initial.out
    fail "apm search sees pinned commit package"
  }
  assert_file_contains /tmp/commit-search-initial.out "1.0.0" \
    "commit tracking exposes pinned v1"
  assert_file_not_contains /tmp/commit-search-initial.out "2.0.0" \
    "commit tracking hides later v2"

  mount -o remount,rw / || true
  delete_store_path "$TOOL_V1_STORE" "commit-tool-v1"
  delete_store_path "$TOOL_V1_DEP_STORE" "commit-tool-v1-dep"
  delete_store_path "$TOOL_V2_STORE" "commit-tool-v2"
  delete_store_path "$TOOL_V2_DEP_STORE" "commit-tool-v2-dep"
  rm -rf "$HOME/.cache/apm"
  mkdir -p "$HOME/.cache/apm"

  $APM install commit-tool --registry commit-reg --yes \
    > /tmp/commit-install.out 2>&1 || {
    cat /tmp/commit-install.out
    fail "apm install downloads pinned commit v1"
  }
  cat /tmp/commit-install.out
  assert_file_contains /tmp/commit-install.out "Downloading 2 NAR" \
    "apm install downloads pinned commit closure"
  assert_store_valid "$TOOL_V1_STORE" "commit-tool v1"
  assert_store_valid "$TOOL_V1_DEP_STORE" "commit-tool v1 dependency"
  assert_store_missing "$TOOL_V2_STORE" "commit-tool v2"
  assert_store_missing "$TOOL_V2_DEP_STORE" "commit-tool v2 dependency"
  PROFILE="/var/lib/profiles/per-user/$USER"
  assert_file_not_exists "$PROFILE/meta/$TOOL_V2_HASH.json" \
    "commit-pinned install does not record later v2 metadata"
  PROFILE_TOOL="$PROFILE/current/bin/commit-tool"
  "$PROFILE_TOOL" > /tmp/commit-run-v1.out
  assert_file_contains /tmp/commit-run-v1.out \
    "^commit-tool 1.0.0 via commit-tool-leaf 1.0.0$" \
    "installed commit-pinned v1 tool executes through dependency"

  $APM update --registry commit-reg > /tmp/commit-update.out 2>&1 || {
    cat /tmp/commit-update.out
    fail "apm update keeps selected commit"
  }
  cat /tmp/commit-update.out
  $APM search commit-tool --registry commit-reg > /tmp/commit-search-after-update.out 2>&1 || {
    cat /tmp/commit-search-after-update.out
    fail "apm search still sees pinned commit package"
  }
  assert_file_contains /tmp/commit-search-after-update.out "1.0.0" \
    "commit tracking still exposes pinned v1 after update"
  assert_file_not_contains /tmp/commit-search-after-update.out "2.0.0" \
    "commit tracking still hides later v2 after update"

  $APM list --upgradable > /tmp/commit-upgradable.out 2>&1 || {
    cat /tmp/commit-upgradable.out
    fail "apm list --upgradable succeeds for commit-pinned registry"
  }
  assert_file_not_contains /tmp/commit-upgradable.out "commit-tool" \
    "commit-pinned registry does not advertise later v2"

  $APM upgrade commit-tool --yes > /tmp/commit-upgrade.out 2>&1 || {
    cat /tmp/commit-upgrade.out
    fail "commit-pinned apm upgrade is a no-op"
  }
  cat /tmp/commit-upgrade.out
  assert_file_contains /tmp/commit-upgrade.out "All packages are up to date" \
    "commit-pinned upgrade reports no candidate"
  assert_file_not_contains /tmp/commit-upgrade.out "Downloading" \
    "commit-pinned upgrade does not download later v2"
  assert_store_missing "$TOOL_V2_STORE" "commit-tool v2"
  assert_store_missing "$TOOL_V2_DEP_STORE" "commit-tool v2 dependency"
  "$PROFILE_TOOL" > /tmp/commit-run-still-v1.out
  assert_file_contains /tmp/commit-run-still-v1.out \
    "^commit-tool 1.0.0 via commit-tool-leaf 1.0.0$" \
    "commit-pinned profile remains on v1"

  kill "$CACHE_PID" 2>/dev/null || true
  wait "$CACHE_PID" 2>/dev/null || true
  check_fail
}
