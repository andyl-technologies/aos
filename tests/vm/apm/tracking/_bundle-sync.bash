# Git-native clean-break tracking VM test.
# Embedded by tests/vm/apm/tracking.nix after fixture preamble and store path exports.

run_tracking_bundle_sync() {
  echo "==> Test: real git-native version tracking after bundle cutover"

  APM_STORE_LOG_PREFIX="git-native"

  publish_git_native_version() {
    version="$1"
    store_path="$2"
    publish_vm_package "$store_path" \
      --name git-native-tool \
      --version "$version" \
      --description "Git-native tracking workflow tool" \
      --license MIT \
      --maintainer tracking@example.invalid \
      --registry git-native-reg \
      --no-commit > "/tmp/git-native-publish-$version.out" 2>&1 || {
      cat "/tmp/git-native-publish-$version.out"
      fail "apr publish git-native-tool $version"
      return
    }
    cat "/tmp/git-native-publish-$version.out"
    $APR cache generate \
      --registry git-native-reg \
      --output /tmp/git-native-cache \
      --cache-url http://127.0.0.1:18109 \
      --priority 49 \
      --no-commit > "/tmp/git-native-cache-generate-$version.out" 2>&1 || {
      cat "/tmp/git-native-cache-generate-$version.out"
      fail "apr cache generate after git-native-tool $version"
      return
    }
    cat "/tmp/git-native-cache-generate-$version.out"
    git -C "$REG_DIR" add -A
    git -C "$REG_DIR" commit -m "release: git-native-tool $version" \
      > "/tmp/git-native-commit-$version.out" 2>&1 || {
      cat "/tmp/git-native-commit-$version.out"
      fail "git commit git-native-tool $version"
      return
    }
    cat "/tmp/git-native-commit-$version.out"
    git -C "$REG_DIR" tag "v$version" \
      > "/tmp/git-native-tag-$version.out" 2>&1 || {
      cat "/tmp/git-native-tag-$version.out"
      fail "git tag v$version"
      return
    }
  }

  TOOL_100_STORE="$GIT_NATIVE_TOOL_100"
  TOOL_100_DEP_STORE="$GIT_NATIVE_LEAF_100"
  TOOL_110_STORE="$GIT_NATIVE_TOOL_110"
  TOOL_110_DEP_STORE="$GIT_NATIVE_LEAF_110"
  TOOL_200_STORE="$GIT_NATIVE_TOOL_200"
  TOOL_200_DEP_STORE="$GIT_NATIVE_LEAF_200"
  TOOL_110_HASH=$(basename "$TOOL_110_STORE" | cut -d- -f1)
  TOOL_110_DEP_HASH=$(basename "$TOOL_110_DEP_STORE" | cut -d- -f1)
  TOOL_200_HASH=$(basename "$TOOL_200_STORE" | cut -d- -f1)
  TOOL_200_DEP_HASH=$(basename "$TOOL_200_DEP_STORE" | cut -d- -f1)

  nix-store -q --references "$TOOL_110_STORE" > /tmp/git-native-110-refs.out
  assert_file_contains /tmp/git-native-110-refs.out "$TOOL_110_DEP_STORE" \
    "git-native-tool 1.1.0 root has a real dependency closure"
  nix-store -q --references "$TOOL_200_STORE" > /tmp/git-native-200-refs.out
  assert_file_contains /tmp/git-native-200-refs.out "$TOOL_200_DEP_STORE" \
    "out-of-range git-native-tool 2.0.0 root has a real dependency closure"

  create_publish_registry git-native-reg
  REG_DIR="$REG_STORAGE/git-native-reg"
  DEFAULT_BRANCH=$(git -C "$REG_DIR" symbolic-ref --short HEAD)
  publish_git_native_version 1.0.0 "$TOOL_100_STORE"
  publish_git_native_version 1.1.0 "$TOOL_110_STORE"
  publish_git_native_version 2.0.0 "$TOOL_200_STORE"
  assert_file_exists "/tmp/git-native-cache/$TOOL_110_HASH.narinfo" \
    "static cache has git-native-tool 1.1.0 narinfo"
  assert_file_exists "/tmp/git-native-cache/$TOOL_110_DEP_HASH.narinfo" \
    "static cache has git-native-tool 1.1.0 dependency narinfo"
  assert_file_exists "/tmp/git-native-cache/$TOOL_200_HASH.narinfo" \
    "static cache has out-of-range git-native-tool 2.0.0 narinfo"
  assert_file_exists "/tmp/git-native-cache/$TOOL_200_DEP_HASH.narinfo" \
    "static cache has out-of-range git-native-tool 2.0.0 dependency narinfo"

  git init --bare --object-format=sha256 /tmp/git-native-origin.git
  git -C /tmp/git-native-origin.git symbolic-ref HEAD "refs/heads/$DEFAULT_BRANCH"
  git -C "$REG_DIR" remote add origin /tmp/git-native-origin.git
  git -C "$REG_DIR" push origin "$DEFAULT_BRANCH"
  git -C "$REG_DIR" push origin --tags

  $IP link set lo up || true
  $IP addr add 127.0.0.1/8 dev lo 2>/dev/null || true

  PYTHONUNBUFFERED=1 python3 -m http.server 18109 --bind 127.0.0.1 \
    --directory /tmp/git-native-cache > /tmp/git-native-cache-http.log 2>&1 &
  CACHE_PID=$!
  for _i in 1 2 3 4 5 6 7 8 9 10; do
    if curl -sf http://127.0.0.1:18109/nix-cache-info >/dev/null; then
      break
    fi
    sleep 1
  done
  if curl -sf http://127.0.0.1:18109/nix-cache-info >/dev/null; then
    pass "git-native static cache HTTP server started"
  else
    cat /tmp/git-native-cache-http.log || true
    fail "git-native static cache HTTP server started"
  fi

  export HOME=/tmp/git-native-consumer
  export USER=gitnativeuser
  mkdir -p "$HOME"
  APM_CONFIG="$HOME/.config/apm"

  $APM registry add --no-verify file:///tmp/git-native-origin.git \
    --name git-native-reg --version "~1" > /tmp/git-native-add.out 2>&1 || {
    cat /tmp/git-native-add.out
    fail "apm registry add resolves best git-native version tag"
  }
  cat /tmp/git-native-add.out

  assert_file_contains "$APM_CONFIG/registries.d/git-native-reg.toml" \
    'version = "~1"' "config keeps git-native version tracking"
  assert_cmd_output_contains "$APR list" "version:~1" \
    "apr list shows version tracking mode"

  $APM search git-native-tool --registry git-native-reg > /tmp/git-native-search.out 2>&1 || {
    cat /tmp/git-native-search.out
    fail "apm search sees best git-native package"
  }
  assert_file_contains /tmp/git-native-search.out "1.1.0" \
    "git-native version tracking exposes best in-range package"
  assert_file_not_contains /tmp/git-native-search.out "2.0.0" \
    "git-native version tracking ignores out-of-range package"

  $APM show git-native-tool --registry git-native-reg > /tmp/git-native-show.out 2>&1 || {
    cat /tmp/git-native-show.out
    fail "apm show resolves best git-native package"
  }
  assert_file_contains /tmp/git-native-show.out "Git-native tracking workflow tool" \
    "apm show displays real package metadata"

  mount -o remount,rw / || true
  delete_store_path "$TOOL_110_STORE" "git-native-tool-1.1.0"
  delete_store_path "$TOOL_110_DEP_STORE" "git-native-tool-1.1.0-dep"
  delete_store_path "$TOOL_200_STORE" "git-native-tool-2.0.0"
  delete_store_path "$TOOL_200_DEP_STORE" "git-native-tool-2.0.0-dep"
  rm -rf "$HOME/.cache/apm"
  mkdir -p "$HOME/.cache/apm"

  $APM install git-native-tool --registry git-native-reg --yes \
    > /tmp/git-native-install.out 2>&1 || {
    cat /tmp/git-native-install.out
    fail "apm install downloads best git-native package"
  }
  cat /tmp/git-native-install.out
  assert_file_contains /tmp/git-native-install.out "Downloading 2 NAR" \
    "apm install downloads git-native closure"
  assert_store_valid "$TOOL_110_STORE" "git-native-tool 1.1.0"
  assert_store_valid "$TOOL_110_DEP_STORE" "git-native-tool 1.1.0 dependency"
  assert_store_missing "$TOOL_200_STORE" "git-native-tool 2.0.0"
  assert_store_missing "$TOOL_200_DEP_STORE" "git-native-tool 2.0.0 dependency"
  PROFILE_TOOL="/var/lib/profiles/per-user/$USER/current/bin/git-native-tool"
  "$PROFILE_TOOL" > /tmp/git-native-run.out
  assert_file_contains /tmp/git-native-run.out \
    "^git-native-tool 1.1.0 via git-native-tool-leaf 1.1.0$" \
    "installed git-native tool executes through dependency"

  if $APR bundle --tag v1.1.0 --output /tmp/bundles --registry git-native-reg \
    > /tmp/bundle-out 2>&1; then
    fail "apr bundle should not exist after git-native cutover"
  elif grep -q "unrecognized subcommand" /tmp/bundle-out; then
    pass "bundle transport command is removed"
  else
    fail "apr bundle failed with unexpected output"
    cat /tmp/bundle-out
  fi

  kill "$CACHE_PID" 2>/dev/null || true
  wait "$CACHE_PID" 2>/dev/null || true
  check_fail
}
