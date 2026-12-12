# Shared assertions and maintainer publish helpers for the rollback VM test.
# Embedded by tests/vm/apm/packages/rollback.nix after fixture preamble.

APM_STORE_LOG_PREFIX="rollback"

echo "==> Test: real apm rollback generation workflow"

ROLLBACK_V1_HASH=$(basename "$ROLLBACK_V1_STORE" | cut -d- -f1)
ROLLBACK_V2_HASH=$(basename "$ROLLBACK_V2_STORE" | cut -d- -f1)
ROLLBACK_V3_HASH=$(basename "$ROLLBACK_V3_STORE" | cut -d- -f1)
PROFILE="/var/lib/profiles/per-user/rollbackuser"
PROFILE_BIN="$PROFILE/current/bin/rollback-tool"

assert_current_generation() {
  expected="$1"
  label="$2"
  current=$(readlink "$PROFILE/current")
  if [ "$current" = "gen-$expected" ]; then
    pass "$label"
  else
    fail "$label (current=$current)"
  fi
}

assert_generation_exists() {
  generation="$1"
  label="$2"
  if [ -d "$PROFILE/gen-$generation" ]; then
    pass "$label"
  else
    fail "$label (missing $PROFILE/gen-$generation)"
  fi
}

assert_generation_missing() {
  generation="$1"
  label="$2"
  if [ ! -e "$PROFILE/gen-$generation" ]; then
    pass "$label"
  else
    fail "$label ($PROFILE/gen-$generation should be pruned)"
  fi
}

assert_current_tool_version() {
  version="$1"
  "$PROFILE_BIN" > "/tmp/rollback-run-$version.out"
  assert_file_contains "/tmp/rollback-run-$version.out" \
    "^rollback-tool $version$" "profile executable runs rollback-tool $version"
}

assert_list_marks_current() {
  generation="$1"
  file="$2"
  if grep -q "gen-$generation: .*rollback-tool .* (current)" "$file"; then
    pass "rollback list marks generation $generation current"
  else
    cat "$file"
    fail "rollback list should mark generation $generation current"
  fi
}

publish_rollback_tool() {
  version="$1"
  store="$2"
  publish_vm_package "$store" \
    --name rollback-tool \
    --version "$version" \
    --description "Executable rollback workflow fixture" \
    --license MIT \
    --maintainer rollback-workflow@example.invalid \
    --registry rollback-reg \
    --no-commit
}

generate_cache() {
  $APR cache generate \
    --registry rollback-reg \
    --output /tmp/rollback-cache \
    --cache-url http://127.0.0.1:18104 \
    --priority 44 \
    --no-commit
}

commit_and_push() {
  message="$1"
  git -C "$REG_DIR" add -A
  git -C "$REG_DIR" commit -m "$message"
  git -C "$REG_DIR" push origin "$DEFAULT_BRANCH"
}

mount -o remount,rw / || true
assert_store_valid "$ROLLBACK_V1_STORE" "rollback-tool-v1"
assert_store_valid "$ROLLBACK_V2_STORE" "rollback-tool-v2"
assert_store_valid "$ROLLBACK_V3_STORE" "rollback-tool-v3"
