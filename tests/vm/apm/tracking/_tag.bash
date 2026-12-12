# Tag tracking mode VM test.
# Embedded by tests/vm/apm/tracking.nix after fixture preamble and store path exports.

run_tracking_tag() {
  echo "==> Test: tag tracking stays pinned to selected tag"

  APM_STORE_LOG_PREFIX="tag"

  publish_tag_version() {
    version="$1"
    store_path="$2"
    publish_vm_package "$store_path" \
      --name tag-tool \
      --version "$version" \
      --description "Tag tracking workflow tool" \
      --license MIT \
      --maintainer tracking@example.invalid \
      --registry tag-reg \
      --no-commit > "/tmp/tag-publish-$version.out" 2>&1 || {
      cat "/tmp/tag-publish-$version.out"
      fail "apr publish tag-tool $version"
      return
    }
    cat "/tmp/tag-publish-$version.out"
    $APR cache generate \
      --registry tag-reg \
      --output /tmp/tag-cache \
      --cache-url http://127.0.0.1:18105 \
      --priority 46 \
      --no-commit > "/tmp/tag-cache-generate-$version.out" 2>&1 || {
      cat "/tmp/tag-cache-generate-$version.out"
      fail "apr cache generate after tag-tool $version"
      return
    }
    cat "/tmp/tag-cache-generate-$version.out"
    git -C "$REG_DIR" add -A
    git -C "$REG_DIR" commit -m "release: tag-tool $version" \
      > "/tmp/tag-commit-$version.out" 2>&1 || {
      cat "/tmp/tag-commit-$version.out"
      fail "git commit tag-tool $version"
      return
    }
    cat "/tmp/tag-commit-$version.out"
  }

  TOOL_V1_STORE="$TAG_TOOL_V1"
  TOOL_V1_DEP_STORE="$TAG_LEAF_V1"
  TOOL_V2_STORE="$TAG_TOOL_V2"
  TOOL_V2_DEP_STORE="$TAG_LEAF_V2"
  TOOL_V1_HASH=$(basename "$TOOL_V1_STORE" | cut -d- -f1)
  TOOL_V1_DEP_HASH=$(basename "$TOOL_V1_DEP_STORE" | cut -d- -f1)
  TOOL_V2_HASH=$(basename "$TOOL_V2_STORE" | cut -d- -f1)
  TOOL_V2_DEP_HASH=$(basename "$TOOL_V2_DEP_STORE" | cut -d- -f1)

  nix-store -q --references "$TOOL_V1_STORE" > /tmp/tag-v1-refs.out
  assert_file_contains /tmp/tag-v1-refs.out "$TOOL_V1_DEP_STORE" \
    "tag-tool v1 root has a real dependency closure"
  nix-store -q --references "$TOOL_V2_STORE" > /tmp/tag-v2-refs.out
  assert_file_contains /tmp/tag-v2-refs.out "$TOOL_V2_DEP_STORE" \
    "tag-tool v2 root has a real dependency closure"

  create_publish_registry tag-reg
  REG_DIR="$REG_STORAGE/tag-reg"
  DEFAULT_BRANCH=$(git -C "$REG_DIR" symbolic-ref --short HEAD)
  publish_tag_version 1.0.0 "$TOOL_V1_STORE"
  git -C "$REG_DIR" tag v1.0.0
  assert_file_exists "/tmp/tag-cache/$TOOL_V1_HASH.narinfo" \
    "static cache has tag-tool v1 narinfo"
  assert_file_exists "/tmp/tag-cache/$TOOL_V1_DEP_HASH.narinfo" \
    "static cache has tag-tool v1 dependency narinfo"

  git init --bare --object-format=sha256 /tmp/tag-origin.git
  git -C /tmp/tag-origin.git symbolic-ref HEAD "refs/heads/$DEFAULT_BRANCH"
  git -C "$REG_DIR" remote add origin /tmp/tag-origin.git
  git -C "$REG_DIR" push origin "$DEFAULT_BRANCH"
  git -C "$REG_DIR" push origin v1.0.0

  $IP link set lo up || true
  $IP addr add 127.0.0.1/8 dev lo 2>/dev/null || true

  PYTHONUNBUFFERED=1 python3 -m http.server 18105 --bind 127.0.0.1 \
    --directory /tmp/tag-cache > /tmp/tag-cache-http.log 2>&1 &
  CACHE_PID=$!
  for _i in 1 2 3 4 5 6 7 8 9 10; do
    if curl -sf http://127.0.0.1:18105/nix-cache-info >/dev/null; then
      break
    fi
    sleep 1
  done
  if curl -sf http://127.0.0.1:18105/nix-cache-info >/dev/null; then
    pass "tag static cache HTTP server started"
  else
    cat /tmp/tag-cache-http.log || true
    fail "tag static cache HTTP server started"
  fi

  export HOME=/tmp/tag-consumer
  export USER=taguser
  mkdir -p "$HOME"
  APM_CONFIG="$HOME/.config/apm"

  $APM registry add --no-verify file:///tmp/tag-origin.git \
    --name tag-reg \
    --tag v1.0.0 > /tmp/tag-add.out 2>&1 || {
    cat /tmp/tag-add.out
    fail "apm registry add syncs selected tag"
  }
  cat /tmp/tag-add.out
  CONFIG_FILE="$APM_CONFIG/registries.d/tag-reg.toml"
  assert_file_contains "$CONFIG_FILE" 'tag = "v1.0.0"' \
    "config has tag = v1.0.0"
  assert_cmd_output_contains "$APR list" "tag:v1.0.0" \
    "apr list shows tag tracking mode"

  $APM search tag-tool --registry tag-reg > /tmp/tag-search-v1.out 2>&1 || {
    cat /tmp/tag-search-v1.out
    fail "apm search sees tagged package"
  }
  assert_file_contains /tmp/tag-search-v1.out "1.0.0" \
    "tag tracking initial sync exposes tagged v1"
  assert_file_not_contains /tmp/tag-search-v1.out "2.0.0" \
    "tag tracking initial sync hides future v2"

  mount -o remount,rw / || true
  delete_store_path "$TOOL_V1_STORE" "tag-tool-v1"
  delete_store_path "$TOOL_V1_DEP_STORE" "tag-tool-v1-dep"
  rm -rf "$HOME/.cache/apm"
  mkdir -p "$HOME/.cache/apm"

  $APM install tag-tool --registry tag-reg --yes \
    > /tmp/tag-install-v1.out 2>&1 || {
    cat /tmp/tag-install-v1.out
    fail "apm install downloads selected tag v1"
  }
  cat /tmp/tag-install-v1.out
  assert_file_contains /tmp/tag-install-v1.out "Downloading 2 NAR" \
    "apm install downloads tag v1 closure"
  assert_store_valid "$TOOL_V1_STORE" "tag-tool v1"
  assert_store_valid "$TOOL_V1_DEP_STORE" "tag-tool v1 dependency"
  PROFILE_TOOL="/var/lib/profiles/per-user/$USER/current/bin/tag-tool"
  "$PROFILE_TOOL" > /tmp/tag-run-v1.out
  assert_file_contains /tmp/tag-run-v1.out \
    "^tag-tool 1.0.0 via tag-tool-leaf 1.0.0$" \
    "installed tag v1 tool executes through dependency"

  export HOME=/tmp
  APM_CONFIG="$HOME/.config/apm"
  publish_tag_version 2.0.0 "$TOOL_V2_STORE"
  assert_file_exists "/tmp/tag-cache/$TOOL_V2_HASH.narinfo" \
    "static cache has tag-tool v2 narinfo on default branch"
  assert_file_exists "/tmp/tag-cache/$TOOL_V2_DEP_HASH.narinfo" \
    "static cache has tag-tool v2 dependency narinfo on default branch"
  git -C "$REG_DIR" push origin "$DEFAULT_BRANCH"

  export HOME=/tmp/tag-consumer
  export USER=taguser
  APM_CONFIG="$HOME/.config/apm"
  delete_store_path "$TOOL_V2_STORE" "tag-tool-v2"
  delete_store_path "$TOOL_V2_DEP_STORE" "tag-tool-v2-dep"
  rm -rf "$HOME/.cache/apm"
  mkdir -p "$HOME/.cache/apm"

  $APM update --registry tag-reg > /tmp/tag-update-after-v2.out 2>&1 || {
    cat /tmp/tag-update-after-v2.out
    fail "apm update keeps selected tag after branch advances"
  }
  cat /tmp/tag-update-after-v2.out
  $APM search tag-tool --registry tag-reg > /tmp/tag-search-after-v2.out 2>&1 || {
    cat /tmp/tag-search-after-v2.out
    fail "apm search still sees selected tag package"
  }
  assert_file_contains /tmp/tag-search-after-v2.out "1.0.0" \
    "tag tracking still exposes v1 after default branch advances"
  assert_file_not_contains /tmp/tag-search-after-v2.out "2.0.0" \
    "tag tracking ignores untagged default branch v2"

  $APM list --upgradable > /tmp/tag-upgradable.out 2>&1 || {
    cat /tmp/tag-upgradable.out
    fail "apm list --upgradable succeeds for tag-pinned registry"
  }
  assert_file_not_contains /tmp/tag-upgradable.out "tag-tool" \
    "tag-pinned registry does not advertise default branch v2"

  $APM upgrade tag-tool --yes > /tmp/tag-upgrade.out 2>&1 || {
    cat /tmp/tag-upgrade.out
    fail "tag-pinned apm upgrade is a no-op"
  }
  cat /tmp/tag-upgrade.out
  assert_file_contains /tmp/tag-upgrade.out "All packages are up to date" \
    "tag-pinned upgrade reports no candidate"
  assert_file_not_contains /tmp/tag-upgrade.out "Downloading" \
    "tag-pinned upgrade does not download default branch v2"
  assert_store_missing "$TOOL_V2_STORE" "tag-tool v2"
  assert_store_missing "$TOOL_V2_DEP_STORE" "tag-tool v2 dependency"
  "$PROFILE_TOOL" > /tmp/tag-run-still-v1.out
  assert_file_contains /tmp/tag-run-still-v1.out \
    "^tag-tool 1.0.0 via tag-tool-leaf 1.0.0$" \
    "tag-pinned profile remains on v1"

  kill "$CACHE_PID" 2>/dev/null || true
  wait "$CACHE_PID" 2>/dev/null || true
  check_fail
}
