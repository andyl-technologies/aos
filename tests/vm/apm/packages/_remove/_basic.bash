# Basic package removal VM test body (run_remove_basic).
# Embedded by tests/vm/apm/packages/remove.nix after fixture preamble.

run_remove_basic() {
APM_STORE_LOG_PREFIX="remove-basic"

echo "==> Test: real apm remove basic workflow"

REMOVE_HASH=$(basename "$REMOVE_STORE" | cut -d- -f1)
PROFILE="/var/lib/profiles/per-user/removebasicuser"
REMOVE_BIN="$PROFILE/current/bin/remove-basic-tool"

mount -o remount,rw / || true
assert_store_valid "$REMOVE_STORE" "remove-basic-tool"

echo "==> Maintainer: publish remove-basic-tool and static cache"
create_publish_registry remove-basic-reg
REG_DIR="$REG_STORAGE/remove-basic-reg"
DEFAULT_BRANCH=$(git -C "$REG_DIR" symbolic-ref --short HEAD)
publish_vm_package "$REMOVE_STORE" \
  --name remove-basic-tool \
  --version 1.0.0 \
  --description "Executable remove basic fixture" \
  --license MIT \
  --maintainer remove-basic@example.invalid \
  --registry remove-basic-reg \
  --no-commit
assert_file_contains "$REG_DIR/packages/r/remove-basic-tool.toml" \
  "$REMOVE_HASH" "published remove-basic metadata records store hash"

$APR cache generate \
  --registry remove-basic-reg \
  --output /tmp/remove-basic-cache \
  --cache-url http://127.0.0.1:18095 \
  --priority 55 \
  --no-commit
assert_file_exists "/tmp/remove-basic-cache/$REMOVE_HASH.narinfo" \
  "static cache has remove-basic-tool narinfo"
assert_file_contains "$REG_DIR/registry.toml" \
  "http://127.0.0.1:18095" "registry records remove-basic cache URL"

git -C "$REG_DIR" add -A
git -C "$REG_DIR" commit -m "release: remove-basic-tool 1.0.0"
git init --bare --object-format=sha256 /tmp/remove-basic-origin.git
git -C "$REG_DIR" remote add origin /tmp/remove-basic-origin.git
git -C "$REG_DIR" push origin "$DEFAULT_BRANCH"

"$IP" link set lo up || true
"$IP" addr add 127.0.0.1/8 dev lo 2>/dev/null || true
PYTHONUNBUFFERED=1 python3 -m http.server 18095 --bind 127.0.0.1 \
  --directory /tmp/remove-basic-cache > /tmp/remove-basic-cache-http.log 2>&1 &
CACHE_PID=$!
if wait_for_cache_server 18095; then
  pass "static cache HTTP server started"
else
  cat /tmp/remove-basic-cache-http.log || true
  fail "static cache HTTP server started"
fi

echo "==> Consumer: install and remove remove-basic-tool"
export HOME=/tmp/remove-basic-consumer
export USER=removebasicuser
mkdir -p "$HOME"
$APM registry add --no-verify file:///tmp/remove-basic-origin.git \
  --name remove-basic-reg \
  --branch "$DEFAULT_BRANCH" > /tmp/remove-basic-registry-add.out 2>&1 || {
  cat /tmp/remove-basic-registry-add.out
  fail "apm registry add syncs remove-basic registry"
}
cat /tmp/remove-basic-registry-add.out

if $APM remove remove-basic-tool --yes > /tmp/remove-basic-empty-remove.out 2>&1; then
  cat /tmp/remove-basic-empty-remove.out
  fail "remove should fail when no profile is installed"
else
  cat /tmp/remove-basic-empty-remove.out
  pass "remove fails before any package is installed"
fi
assert_file_contains /tmp/remove-basic-empty-remove.out "nothing installed" \
  "empty remove reports no current generation"
if [ ! -e "$PROFILE" ]; then
  pass "empty remove leaves profile directory absent"
else
  find "$PROFILE" -maxdepth 2 -print
  fail "empty remove should not initialize profile state"
fi

if $APM autoremove --yes > /tmp/remove-basic-empty-autoremove.out 2>&1; then
  cat /tmp/remove-basic-empty-autoremove.out
  fail "autoremove should fail when no profile is installed"
else
  cat /tmp/remove-basic-empty-autoremove.out
  pass "autoremove fails before any package is installed"
fi
assert_file_contains /tmp/remove-basic-empty-autoremove.out "nothing installed" \
  "empty autoremove reports no current generation"
if [ ! -e "$PROFILE" ]; then
  pass "empty autoremove leaves profile directory absent"
else
  find "$PROFILE" -maxdepth 2 -print
  fail "empty autoremove should not initialize profile state"
fi

if $APM remove remove-basic-tool --dry-run > /tmp/remove-basic-empty-dry-run.out 2>&1; then
  cat /tmp/remove-basic-empty-dry-run.out
  fail "remove dry-run should fail when no profile is installed"
else
  cat /tmp/remove-basic-empty-dry-run.out
  pass "remove dry-run fails before any package is installed"
fi
assert_file_contains /tmp/remove-basic-empty-dry-run.out "nothing installed" \
  "empty remove dry-run reports no current generation"
if [ ! -e "$PROFILE" ]; then
  pass "empty remove dry-run leaves profile directory absent"
else
  find "$PROFILE" -maxdepth 2 -print
  fail "empty remove dry-run should not initialize profile state"
fi

if $APM autoremove --dry-run > /tmp/remove-basic-empty-autoremove-dry-run.out 2>&1; then
  cat /tmp/remove-basic-empty-autoremove-dry-run.out
  fail "autoremove dry-run should fail when no profile is installed"
else
  cat /tmp/remove-basic-empty-autoremove-dry-run.out
  pass "autoremove dry-run fails before any package is installed"
fi
assert_file_contains /tmp/remove-basic-empty-autoremove-dry-run.out "nothing installed" \
  "empty autoremove dry-run reports no current generation"
if [ ! -e "$PROFILE" ]; then
  pass "empty autoremove dry-run leaves profile directory absent"
else
  find "$PROFILE" -maxdepth 2 -print
  fail "empty autoremove dry-run should not initialize profile state"
fi

delete_store_path "$REMOVE_STORE" "remove-basic-tool"
rm -rf "$HOME/.cache/apm"
mkdir -p "$HOME/.cache/apm"
$APM install remove-basic-tool --registry remove-basic-reg --yes > /tmp/remove-basic-install.out 2>&1 || {
  cat /tmp/remove-basic-install.out
  fail "apm install remove-basic-tool succeeds"
}
cat /tmp/remove-basic-install.out
assert_file_contains /tmp/remove-basic-install.out "Downloading 1 NAR" \
  "remove-basic install downloads package NAR"
assert_file_contains /tmp/remove-basic-install.out "Installed 1 package" \
  "remove-basic install creates profile generation"
"$REMOVE_BIN" > /tmp/remove-basic-run.out
assert_file_contains /tmp/remove-basic-run.out "^remove-basic-tool 1.0.0$" \
  "remove-basic executable runs before removal"
assert_file_contains "$PROFILE/meta/$REMOVE_HASH.json" '"explicit": true' \
  "remove-basic install writes explicit metadata"
if [ "$(readlink "$PROFILE/current")" = "gen-1" ] && [ "$(generation_count)" = "1" ]; then
  pass "remove-basic install creates generation 1"
else
  fail "remove-basic install should create gen-1"
fi

$APM remove remove-basic-tool --dry-run > /tmp/remove-basic-remove-dry-run.out 2>&1 || {
  cat /tmp/remove-basic-remove-dry-run.out
  fail "apm remove --dry-run remove-basic-tool succeeds"
}
cat /tmp/remove-basic-remove-dry-run.out
assert_file_contains /tmp/remove-basic-remove-dry-run.out "will be REMOVED" \
  "remove dry-run prints removal plan"
assert_file_contains /tmp/remove-basic-remove-dry-run.out "Dry run -- no changes made" \
  "remove dry-run reports no mutation"
assert_file_not_contains /tmp/remove-basic-remove-dry-run.out "Creating new generation" \
  "remove dry-run does not create a generation"
assert_file_exists "$PROFILE/meta/$REMOVE_HASH.json" \
  "remove dry-run preserves installed metadata"
"$REMOVE_BIN" > /tmp/remove-basic-run-after-dry-run.out
assert_file_contains /tmp/remove-basic-run-after-dry-run.out "^remove-basic-tool 1.0.0$" \
  "remove dry-run leaves executable active"
if [ "$(readlink "$PROFILE/current")" = "gen-1" ] && [ "$(generation_count)" = "1" ]; then
  pass "remove dry-run keeps generation 1 active"
else
  fail "remove dry-run should keep gen-1"
fi

$APM remove remove-basic-tool --yes > /tmp/remove-basic-remove.out 2>&1 || {
  cat /tmp/remove-basic-remove.out
  fail "apm remove remove-basic-tool succeeds"
}
cat /tmp/remove-basic-remove.out
assert_file_contains /tmp/remove-basic-remove.out "will be REMOVED" \
  "remove prints removal plan"
assert_file_contains /tmp/remove-basic-remove.out "Removed 1 package" \
  "remove reports package removal"
assert_store_valid "$REMOVE_STORE" "remove-basic-tool remains in store"
assert_file_not_exists "$PROFILE/meta/$REMOVE_HASH.json" \
  "remove deletes installed metadata"
if [ ! -e "$REMOVE_BIN" ]; then
  pass "remove drops executable from active profile"
else
  fail "remove should drop executable from active profile"
fi
if [ "$(readlink "$PROFILE/current")" = "gen-2" ] && [ "$(generation_count)" = "2" ]; then
  pass "remove creates generation 2"
else
  fail "remove should create gen-2"
fi

$APM list --installed > /tmp/remove-basic-installed.out 2>&1 || {
  cat /tmp/remove-basic-installed.out
  fail "apm list --installed succeeds after remove"
}
assert_file_not_contains /tmp/remove-basic-installed.out "remove-basic-tool" \
  "removed package is absent from installed list"

$APM remove remove-basic-tool --yes > /tmp/remove-basic-repeat.out 2>&1 && {
  cat /tmp/remove-basic-repeat.out
  fail "repeat remove should fail once package is absent"
} || true
cat /tmp/remove-basic-repeat.out
assert_file_contains /tmp/remove-basic-repeat.out "not found" \
  "repeat remove reports package is absent"
if [ "$(readlink "$PROFILE/current")" = "gen-2" ] && [ "$(generation_count)" = "2" ]; then
  pass "repeat failed remove does not create a generation"
else
  fail "repeat failed remove should keep generation 2"
fi

if kill "$CACHE_PID" 2>/dev/null; then
  pass "static cache HTTP server stopped"
fi
wait "$CACHE_PID" 2>/dev/null || true

check_fail
}
