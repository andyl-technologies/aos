# Version (^) tracking mode VM test.
# Embedded by tests/vm/apm/tracking.nix after fixture preamble and store path exports.

run_tracking_version_caret() {
  echo "==> Test: version caret tracking follows best matching tag"

  APM_STORE_LOG_PREFIX="vcaret"

  publish_vcaret_version() {
    version="$1"
    store_path="$2"
    publish_vm_package "$store_path" \
      --name vcaret-tool \
      --version "$version" \
      --description "Caret tracking workflow tool" \
      --license MIT \
      --maintainer tracking@example.invalid \
      --registry vcaret-reg \
      --no-commit > "/tmp/vcaret-publish-$version.out" 2>&1 || {
      cat "/tmp/vcaret-publish-$version.out"
      fail "apr publish vcaret-tool $version"
      return
    }
    cat "/tmp/vcaret-publish-$version.out"
    $APR cache generate \
      --registry vcaret-reg \
      --output /tmp/vcaret-cache \
      --cache-url http://127.0.0.1:18107 \
      --priority 48 \
      --no-commit > "/tmp/vcaret-cache-generate-$version.out" 2>&1 || {
      cat "/tmp/vcaret-cache-generate-$version.out"
      fail "apr cache generate after vcaret-tool $version"
      return
    }
    cat "/tmp/vcaret-cache-generate-$version.out"
    git -C "$REG_DIR" add -A
    git -C "$REG_DIR" commit -m "release: vcaret-tool $version" \
      > "/tmp/vcaret-commit-$version.out" 2>&1 || {
      cat "/tmp/vcaret-commit-$version.out"
      fail "git commit vcaret-tool $version"
      return
    }
    cat "/tmp/vcaret-commit-$version.out"
    git -C "$REG_DIR" tag "v$version" \
      > "/tmp/vcaret-tag-$version.out" 2>&1 || {
      cat "/tmp/vcaret-tag-$version.out"
      fail "git tag v$version"
      return
    }
  }

  TOOL_100_STORE="$VCARET_TOOL_100"
  TOOL_100_DEP_STORE="$VCARET_LEAF_100"
  TOOL_120_STORE="$VCARET_TOOL_120"
  TOOL_120_DEP_STORE="$VCARET_LEAF_120"
  TOOL_130_STORE="$VCARET_TOOL_130"
  TOOL_130_DEP_STORE="$VCARET_LEAF_130"
  TOOL_200_STORE="$VCARET_TOOL_200"
  TOOL_200_DEP_STORE="$VCARET_LEAF_200"
  TOOL_210_STORE="$VCARET_TOOL_210"
  TOOL_210_DEP_STORE="$VCARET_LEAF_210"
  TOOL_120_HASH=$(basename "$TOOL_120_STORE" | cut -d- -f1)
  TOOL_120_DEP_HASH=$(basename "$TOOL_120_DEP_STORE" | cut -d- -f1)
  TOOL_130_HASH=$(basename "$TOOL_130_STORE" | cut -d- -f1)
  TOOL_130_DEP_HASH=$(basename "$TOOL_130_DEP_STORE" | cut -d- -f1)
  TOOL_200_HASH=$(basename "$TOOL_200_STORE" | cut -d- -f1)
  TOOL_200_DEP_HASH=$(basename "$TOOL_200_DEP_STORE" | cut -d- -f1)
  TOOL_210_HASH=$(basename "$TOOL_210_STORE" | cut -d- -f1)
  TOOL_210_DEP_HASH=$(basename "$TOOL_210_DEP_STORE" | cut -d- -f1)

  nix-store -q --references "$TOOL_120_STORE" > /tmp/vcaret-120-refs.out
  assert_file_contains /tmp/vcaret-120-refs.out "$TOOL_120_DEP_STORE" \
    "vcaret-tool 1.2.0 root has a real dependency closure"
  nix-store -q --references "$TOOL_130_STORE" > /tmp/vcaret-130-refs.out
  assert_file_contains /tmp/vcaret-130-refs.out "$TOOL_130_DEP_STORE" \
    "vcaret-tool 1.3.0 root has a real dependency closure"
  nix-store -q --references "$TOOL_210_STORE" > /tmp/vcaret-210-refs.out
  assert_file_contains /tmp/vcaret-210-refs.out "$TOOL_210_DEP_STORE" \
    "out-of-range vcaret-tool 2.1.0 root has a real dependency closure"

  create_publish_registry vcaret-reg
  REG_DIR="$REG_STORAGE/vcaret-reg"
  DEFAULT_BRANCH=$(git -C "$REG_DIR" symbolic-ref --short HEAD)
  publish_vcaret_version 1.0.0 "$TOOL_100_STORE"
  publish_vcaret_version 1.2.0 "$TOOL_120_STORE"
  publish_vcaret_version 2.0.0 "$TOOL_200_STORE"
  assert_file_exists "/tmp/vcaret-cache/$TOOL_120_HASH.narinfo" \
    "static cache has vcaret-tool 1.2.0 narinfo"
  assert_file_exists "/tmp/vcaret-cache/$TOOL_120_DEP_HASH.narinfo" \
    "static cache has vcaret-tool 1.2.0 dependency narinfo"
  assert_file_exists "/tmp/vcaret-cache/$TOOL_200_HASH.narinfo" \
    "static cache has out-of-range 2.0.0 narinfo"
  assert_file_exists "/tmp/vcaret-cache/$TOOL_200_DEP_HASH.narinfo" \
    "static cache has out-of-range 2.0.0 dependency narinfo"

  git init --bare --object-format=sha256 /tmp/vcaret-origin.git
  git -C /tmp/vcaret-origin.git symbolic-ref HEAD "refs/heads/$DEFAULT_BRANCH"
  git -C "$REG_DIR" remote add origin /tmp/vcaret-origin.git
  git -C "$REG_DIR" push origin "$DEFAULT_BRANCH"
  git -C "$REG_DIR" push origin --tags

  $IP link set lo up || true
  $IP addr add 127.0.0.1/8 dev lo 2>/dev/null || true

  PYTHONUNBUFFERED=1 python3 -m http.server 18107 --bind 127.0.0.1 \
    --directory /tmp/vcaret-cache > /tmp/vcaret-cache-http.log 2>&1 &
  CACHE_PID=$!
  for _i in 1 2 3 4 5 6 7 8 9 10; do
    if curl -sf http://127.0.0.1:18107/nix-cache-info >/dev/null; then
      break
    fi
    sleep 1
  done
  if curl -sf http://127.0.0.1:18107/nix-cache-info >/dev/null; then
    pass "vcaret static cache HTTP server started"
  else
    cat /tmp/vcaret-cache-http.log || true
    fail "vcaret static cache HTTP server started"
  fi

  export HOME=/tmp/vcaret-consumer
  export USER=vcaretuser
  mkdir -p "$HOME"
  APM_CONFIG="$HOME/.config/apm"

  $APM registry add --no-verify file:///tmp/vcaret-origin.git \
    --name vcaret-reg \
    --version "^1" > /tmp/vcaret-add.out 2>&1 || {
    cat /tmp/vcaret-add.out
    fail "apm registry add resolves best initial caret tag"
  }
  cat /tmp/vcaret-add.out
  CONFIG_FILE="$APM_CONFIG/registries.d/vcaret-reg.toml"
  assert_file_contains "$CONFIG_FILE" 'version = "^1"' \
    "config has version = ^1"
  assert_cmd_output_contains "$APR list" "version:^1" \
    "apr list shows version tracking mode"

  $APM search vcaret-tool --registry vcaret-reg > /tmp/vcaret-search-initial.out 2>&1 || {
    cat /tmp/vcaret-search-initial.out
    fail "apm search sees initial best caret package"
  }
  assert_file_contains /tmp/vcaret-search-initial.out "1.2.0" \
    "caret tracking selects initial best 1.x tag"
  assert_file_not_contains /tmp/vcaret-search-initial.out "2.0.0" \
    "caret tracking ignores initial out-of-range 2.0.0 tag"

  mount -o remount,rw / || true
  delete_store_path "$TOOL_120_STORE" "vcaret-tool-1.2.0"
  delete_store_path "$TOOL_120_DEP_STORE" "vcaret-tool-1.2.0-dep"
  rm -rf "$HOME/.cache/apm"
  mkdir -p "$HOME/.cache/apm"

  $APM install vcaret-tool --registry vcaret-reg --yes \
    > /tmp/vcaret-install.out 2>&1 || {
    cat /tmp/vcaret-install.out
    fail "apm install downloads initial best caret package"
  }
  cat /tmp/vcaret-install.out
  assert_file_contains /tmp/vcaret-install.out "Downloading 2 NAR" \
    "apm install downloads initial caret closure"
  assert_store_valid "$TOOL_120_STORE" "vcaret-tool 1.2.0"
  assert_store_valid "$TOOL_120_DEP_STORE" "vcaret-tool 1.2.0 dependency"
  PROFILE="/var/lib/profiles/per-user/$USER"
  assert_file_not_exists "$PROFILE/meta/$TOOL_200_HASH.json" \
    "initial caret install does not record out-of-range 2.0.0 metadata"
  if [ -L "$PROFILE/current/usr/$TOOL_200_HASH" ]; then
    fail "initial caret install should not root out-of-range 2.0.0"
  else
    pass "initial caret install does not root out-of-range 2.0.0"
  fi
  PROFILE_TOOL="/var/lib/profiles/per-user/$USER/current/bin/vcaret-tool"
  "$PROFILE_TOOL" > /tmp/vcaret-run-initial.out
  assert_file_contains /tmp/vcaret-run-initial.out \
    "^vcaret-tool 1.2.0 via vcaret-tool-leaf 1.2.0$" \
    "installed initial caret tool executes through dependency"

  export HOME=/tmp
  APM_CONFIG="$HOME/.config/apm"
  git -C "$REG_DIR" checkout -b maintenance-1 v1.2.0
  publish_vcaret_version 1.3.0 "$TOOL_130_STORE"
  git -C "$REG_DIR" checkout "$DEFAULT_BRANCH"
  publish_vcaret_version 2.1.0 "$TOOL_210_STORE"
  assert_file_exists "/tmp/vcaret-cache/$TOOL_130_HASH.narinfo" \
    "static cache has in-range vcaret-tool 1.3.0 narinfo"
  assert_file_exists "/tmp/vcaret-cache/$TOOL_130_DEP_HASH.narinfo" \
    "static cache has in-range vcaret-tool 1.3.0 dependency narinfo"
  assert_file_exists "/tmp/vcaret-cache/$TOOL_210_HASH.narinfo" \
    "static cache has out-of-range vcaret-tool 2.1.0 narinfo"
  assert_file_exists "/tmp/vcaret-cache/$TOOL_210_DEP_HASH.narinfo" \
    "static cache has out-of-range vcaret-tool 2.1.0 dependency narinfo"
  git -C "$REG_DIR" push origin "$DEFAULT_BRANCH"
  git -C "$REG_DIR" push origin maintenance-1
  git -C "$REG_DIR" push origin --tags

  export HOME=/tmp/vcaret-consumer
  export USER=vcaretuser
  APM_CONFIG="$HOME/.config/apm"
  delete_store_path "$TOOL_130_STORE" "vcaret-tool-1.3.0"
  delete_store_path "$TOOL_130_DEP_STORE" "vcaret-tool-1.3.0-dep"
  delete_store_path "$TOOL_210_STORE" "vcaret-tool-2.1.0"
  delete_store_path "$TOOL_210_DEP_STORE" "vcaret-tool-2.1.0-dep"
  rm -rf "$HOME/.cache/apm"
  mkdir -p "$HOME/.cache/apm"

  $APM update --registry vcaret-reg > /tmp/vcaret-update.out 2>&1 || {
    cat /tmp/vcaret-update.out
    fail "apm update advances to best in-range caret tag"
  }
  cat /tmp/vcaret-update.out
  $APM list --upgradable > /tmp/vcaret-upgradable.out 2>&1 || {
    cat /tmp/vcaret-upgradable.out
    fail "apm list --upgradable sees in-range caret update"
  }
  assert_file_contains /tmp/vcaret-upgradable.out "vcaret-tool" \
    "caret update names package"
  assert_file_contains /tmp/vcaret-upgradable.out "1.3.0" \
    "caret update shows best in-range 1.3.0"
  assert_file_not_contains /tmp/vcaret-upgradable.out "2.1.0" \
    "caret update ignores out-of-range 2.1.0"

  $APM upgrade vcaret-tool --yes > /tmp/vcaret-upgrade.out 2>&1 || {
    cat /tmp/vcaret-upgrade.out
    fail "apm upgrade downloads in-range caret update"
  }
  cat /tmp/vcaret-upgrade.out
  assert_file_contains /tmp/vcaret-upgrade.out "vcaret-tool (1.2.0 -> 1.3.0)" \
    "caret upgrade plans in-range update"
  assert_file_not_contains /tmp/vcaret-upgrade.out "2.1.0" \
    "caret upgrade does not plan out-of-range update"
  assert_file_contains /tmp/vcaret-upgrade.out "Downloading 2 NAR" \
    "caret upgrade downloads in-range closure"
  assert_store_valid "$TOOL_130_STORE" "vcaret-tool 1.3.0"
  assert_store_valid "$TOOL_130_DEP_STORE" "vcaret-tool 1.3.0 dependency"
  assert_store_missing "$TOOL_210_STORE" "vcaret-tool 2.1.0"
  assert_store_missing "$TOOL_210_DEP_STORE" "vcaret-tool 2.1.0 dependency"
  "$PROFILE_TOOL" > /tmp/vcaret-run-upgraded.out
  assert_file_contains /tmp/vcaret-run-upgraded.out \
    "^vcaret-tool 1.3.0 via vcaret-tool-leaf 1.3.0$" \
    "upgraded caret tool executes through dependency"

  kill "$CACHE_PID" 2>/dev/null || true
  wait "$CACHE_PID" 2>/dev/null || true
  check_fail
}
