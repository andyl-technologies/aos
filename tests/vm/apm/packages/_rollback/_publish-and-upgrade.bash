# Phase 1 of the rollback VM test: publish v1-v3, empty profile rollback
# error checks, and consumer install/upgrades across generations 1-3.
# Embedded by tests/vm/apm/packages/rollback.nix after _helpers.bash.

echo "==> Maintainer: publish rollback-tool 1.0.0 and static cache"
create_publish_registry rollback-reg
REG_DIR="$REG_STORAGE/rollback-reg"
DEFAULT_BRANCH=$(git -C "$REG_DIR" symbolic-ref --short HEAD)
publish_rollback_tool 1.0.0 "$ROLLBACK_V1_STORE"
assert_file_contains "$REG_DIR/packages/r/rollback-tool.toml" \
  "$ROLLBACK_V1_HASH" "published rollback v1 metadata records store hash"
generate_cache
assert_file_exists "/tmp/rollback-cache/$ROLLBACK_V1_HASH.narinfo" \
  "static cache has rollback-tool v1 narinfo"
assert_file_contains "$REG_DIR/registry.toml" \
  "http://127.0.0.1:18104" "registry records rollback cache URL"

git init --bare --object-format=sha256 /tmp/rollback-origin.git
git -C "$REG_DIR" remote add origin /tmp/rollback-origin.git
commit_and_push "release: rollback-tool 1.0.0"

"$IP" link set lo up || true
"$IP" addr add 127.0.0.1/8 dev lo 2>/dev/null || true
PYTHONUNBUFFERED=1 python3 -m http.server 18104 --bind 127.0.0.1 \
  --directory /tmp/rollback-cache > /tmp/rollback-cache-http.log 2>&1 &
CACHE_PID=$!
if wait_for_cache_server 18104; then
  pass "static cache HTTP server started"
else
  cat /tmp/rollback-cache-http.log || true
  fail "static cache HTTP server started"
fi

echo "==> Consumer: install rollback-tool 1.0.0"
export HOME=/tmp/rollback-consumer
export USER=rollbackuser
mkdir -p "$HOME"
$APM registry add --no-verify file:///tmp/rollback-origin.git \
  --name rollback-reg \
  --branch "$DEFAULT_BRANCH" > /tmp/rollback-registry-add.out 2>&1 || {
  cat /tmp/rollback-registry-add.out
  fail "apm registry add syncs rollback registry"
}
cat /tmp/rollback-registry-add.out

$APM clean --generations --keep 1 > /tmp/rollback-empty-clean-generations.out 2>&1 || {
  cat /tmp/rollback-empty-clean-generations.out
  fail "clean generations succeeds before any package is installed"
}
cat /tmp/rollback-empty-clean-generations.out
assert_file_contains /tmp/rollback-empty-clean-generations.out "No old generations to remove" \
  "empty clean generations reports no stale generations"
if [ ! -e "$PROFILE" ]; then
  pass "empty clean generations leaves profile directory absent"
else
  find "$PROFILE" -maxdepth 2 -print
  fail "empty clean generations should not initialize profile state"
fi

if $APM rollback > /tmp/rollback-empty.out 2>&1; then
  cat /tmp/rollback-empty.out
  fail "rollback should fail when no profile generation is active"
else
  cat /tmp/rollback-empty.out
  pass "rollback fails before any package is installed"
fi
assert_file_contains /tmp/rollback-empty.out "no active generation" \
  "empty rollback reports missing active generation"
if [ ! -e "$PROFILE" ]; then
  pass "empty rollback leaves profile directory absent"
else
  find "$PROFILE" -maxdepth 2 -print
  fail "empty rollback should not initialize profile state"
fi

if $APM rollback --dry-run > /tmp/rollback-empty-dry-run.out 2>&1; then
  cat /tmp/rollback-empty-dry-run.out
  fail "rollback dry-run should fail when no profile generation is active"
else
  cat /tmp/rollback-empty-dry-run.out
  pass "rollback dry-run fails before any package is installed"
fi
assert_file_contains /tmp/rollback-empty-dry-run.out "no active generation" \
  "empty rollback dry-run reports missing active generation"
if [ ! -e "$PROFILE" ]; then
  pass "empty rollback dry-run leaves profile directory absent"
else
  find "$PROFILE" -maxdepth 2 -print
  fail "empty rollback dry-run should not initialize profile state"
fi

delete_store_path "$ROLLBACK_V1_STORE" "rollback-tool-v1"
rm -rf "$HOME/.cache/apm"
mkdir -p "$HOME/.cache/apm"
$APM install rollback-tool --registry rollback-reg --yes \
  > /tmp/rollback-install-v1.out 2>&1 || {
  cat /tmp/rollback-install-v1.out
  fail "apm installs rollback-tool v1"
}
cat /tmp/rollback-install-v1.out
assert_file_contains /tmp/rollback-install-v1.out "Downloading" \
  "apm install downloads rollback-tool v1"
assert_file_contains /tmp/rollback-install-v1.out "Installed 1 package" \
  "apm install creates rollback generation 1"
assert_store_valid "$ROLLBACK_V1_STORE" "rollback-tool-v1"
assert_current_generation 1 "rollback profile current is generation 1"
assert_current_tool_version 1.0.0

$APM rollback --list > /tmp/rollback-list-v1.out 2>&1 || {
  cat /tmp/rollback-list-v1.out
  fail "apm rollback --list shows package generations"
}
cat /tmp/rollback-list-v1.out
assert_file_contains /tmp/rollback-list-v1.out "Profile generations" \
  "rollback --list uses package profile generations"
assert_file_not_contains /tmp/rollback-list-v1.out "System generations" \
  "rollback --list does not route to system generations without --system"
assert_file_contains /tmp/rollback-list-v1.out "gen-1: rollback-tool 1.0.0" \
  "rollback --list shows generation 1 package version"
assert_list_marks_current 1 /tmp/rollback-list-v1.out

echo "==> Maintainer: publish rollback-tool 2.0.0"
export HOME=/tmp
export USER=root
publish_rollback_tool 2.0.0 "$ROLLBACK_V2_STORE"
assert_file_contains "$REG_DIR/packages/r/rollback-tool.toml" \
  "$ROLLBACK_V2_HASH" "published rollback v2 metadata records store hash"
generate_cache
assert_file_exists "/tmp/rollback-cache/$ROLLBACK_V2_HASH.narinfo" \
  "static cache has rollback-tool v2 narinfo"
commit_and_push "release: rollback-tool 2.0.0"

echo "==> Consumer: upgrade to rollback-tool 2.0.0"
export HOME=/tmp/rollback-consumer
export USER=rollbackuser
delete_store_path "$ROLLBACK_V2_STORE" "rollback-tool-v2"
rm -rf "$HOME/.cache/apm"
mkdir -p "$HOME/.cache/apm"
$APM update --registry rollback-reg > /tmp/rollback-update-v2.out 2>&1 || {
  cat /tmp/rollback-update-v2.out
  fail "apm update fetches rollback-tool v2 metadata"
}
$APM upgrade rollback-tool --yes > /tmp/rollback-upgrade-v2.out 2>&1 || {
  cat /tmp/rollback-upgrade-v2.out
  fail "apm upgrades rollback-tool to v2"
}
cat /tmp/rollback-upgrade-v2.out
assert_file_contains /tmp/rollback-upgrade-v2.out "Downloading" \
  "apm upgrade downloads rollback-tool v2"
assert_file_contains /tmp/rollback-upgrade-v2.out "Upgraded 1 package" \
  "apm upgrade creates rollback generation 2"
assert_current_generation 2 "rollback profile current is generation 2"
assert_current_tool_version 2.0.0

echo "==> Maintainer: publish rollback-tool 3.0.0"
export HOME=/tmp
export USER=root
publish_rollback_tool 3.0.0 "$ROLLBACK_V3_STORE"
assert_file_contains "$REG_DIR/packages/r/rollback-tool.toml" \
  "$ROLLBACK_V3_HASH" "published rollback v3 metadata records store hash"
generate_cache
assert_file_exists "/tmp/rollback-cache/$ROLLBACK_V3_HASH.narinfo" \
  "static cache has rollback-tool v3 narinfo"
commit_and_push "release: rollback-tool 3.0.0"

echo "==> Consumer: upgrade to rollback-tool 3.0.0"
export HOME=/tmp/rollback-consumer
export USER=rollbackuser
delete_store_path "$ROLLBACK_V3_STORE" "rollback-tool-v3"
rm -rf "$HOME/.cache/apm"
mkdir -p "$HOME/.cache/apm"
$APM update --registry rollback-reg > /tmp/rollback-update-v3.out 2>&1 || {
  cat /tmp/rollback-update-v3.out
  fail "apm update fetches rollback-tool v3 metadata"
}
$APM upgrade rollback-tool --yes > /tmp/rollback-upgrade-v3.out 2>&1 || {
  cat /tmp/rollback-upgrade-v3.out
  fail "apm upgrades rollback-tool to v3"
}
cat /tmp/rollback-upgrade-v3.out
assert_file_contains /tmp/rollback-upgrade-v3.out "Downloading" \
  "apm upgrade downloads rollback-tool v3"
assert_file_contains /tmp/rollback-upgrade-v3.out "Upgraded 1 package" \
  "apm upgrade creates rollback generation 3"
assert_current_generation 3 "rollback profile current is generation 3"
assert_current_tool_version 3.0.0

$APM rollback --list > /tmp/rollback-list-v3.out 2>&1 || {
  cat /tmp/rollback-list-v3.out
  fail "apm rollback --list shows all package generations"
}
cat /tmp/rollback-list-v3.out
assert_file_contains /tmp/rollback-list-v3.out "gen-1: rollback-tool 1.0.0" \
  "rollback --list shows generation 1 version"
assert_file_contains /tmp/rollback-list-v3.out "gen-2: rollback-tool 2.0.0" \
  "rollback --list shows generation 2 version"
assert_file_contains /tmp/rollback-list-v3.out "gen-3: rollback-tool 3.0.0" \
  "rollback --list shows generation 3 version"
assert_list_marks_current 3 /tmp/rollback-list-v3.out
