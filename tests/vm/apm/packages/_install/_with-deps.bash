# Multi-root and dependency install VM test script extracted from
# tests/vm/apm/packages/install.nix.
# Embedded via builtins.readFile after fixture preamble and store path exports.

run_install_with_deps() {
APM_STORE_LOG_PREFIX="deps"

echo "==> Test: real apm install with dependency and multi-root workflow"

BASIC_HASH=$(basename "$BASIC_STORE" | cut -d- -f1)
DEP_HASH=$(basename "$DEP_STORE" | cut -d- -f1)
WRAPPER_HASH=$(basename "$WRAPPER_STORE" | cut -d- -f1)
PROFILE="/var/lib/profiles/per-user/depsuser"
BASIC_BIN="$PROFILE/current/bin/install-basic-tool"
DEP_BIN="$PROFILE/current/bin/install-libfoo"
WRAPPER_BIN="$PROFILE/current/bin/install-with-deps"

mount -o remount,rw / || true
assert_store_valid "$BASIC_STORE" "install-basic-tool"
assert_store_valid "$DEP_STORE" "install-libfoo"
assert_store_valid "$WRAPPER_STORE" "install-with-deps"
nix-store -q --references "$WRAPPER_STORE" > /tmp/install-with-deps-refs.out
assert_file_contains /tmp/install-with-deps-refs.out "$DEP_STORE" \
  "install-with-deps has a real Nix reference to install-libfoo"

echo "==> Maintainer: publish dependency, wrapper, second root, and static cache"
create_publish_registry install-deps-reg
REG_DIR="$REG_STORAGE/install-deps-reg"
DEFAULT_BRANCH=$(git -C "$REG_DIR" symbolic-ref --short HEAD)
publish_vm_package "$BASIC_STORE" \
  --name install-basic-tool \
  --version 1.0.0 \
  --description "Second explicit install root fixture" \
  --license MIT \
  --maintainer install-deps@example.invalid \
  --registry install-deps-reg \
  --no-commit
assert_file_contains "$REG_DIR/packages/i/install-basic-tool.toml" \
  "$BASIC_HASH" "published second-root metadata records store hash"
publish_vm_package "$DEP_STORE" \
  --name install-libfoo \
  --version 1.0.0 \
  --description "Runtime dependency install fixture" \
  --license MIT \
  --maintainer install-deps@example.invalid \
  --registry install-deps-reg \
  --no-commit
assert_file_contains "$REG_DIR/packages/i/install-libfoo.toml" \
  "$DEP_HASH" "published dependency metadata records store hash"
publish_vm_package "$WRAPPER_STORE" \
  --name install-with-deps \
  --version 2.0.0 \
  --description "Executable install dependency fixture" \
  --license MIT \
  --maintainer install-deps@example.invalid \
  --registry install-deps-reg \
  --no-commit
assert_file_contains "$REG_DIR/packages/i/install-with-deps.toml" \
  "$WRAPPER_HASH" "published wrapper metadata records store hash"
assert_file_contains "$REG_DIR/store/$(printf %.2s "$WRAPPER_HASH")/$WRAPPER_HASH" \
  "$DEP_HASH" "published wrapper metadata records dependency reference"
assert_file_contains "$REG_DIR/store/$(printf %.2s "$WRAPPER_HASH")/$WRAPPER_HASH" \
  "$DEP_HASH" "published wrapper closure records dependency"

$APR cache generate \
  --registry install-deps-reg \
  --output /tmp/install-deps-cache \
  --cache-url http://127.0.0.1:18094 \
  --priority 54 \
  --no-commit
assert_file_exists "/tmp/install-deps-cache/$BASIC_HASH.narinfo" \
  "static cache has second-root narinfo"
assert_file_exists "/tmp/install-deps-cache/$DEP_HASH.narinfo" \
  "static cache has dependency narinfo"
assert_file_exists "/tmp/install-deps-cache/$WRAPPER_HASH.narinfo" \
  "static cache has wrapper narinfo"
assert_file_contains "$REG_DIR/registry.toml" \
  "http://127.0.0.1:18094" "registry records deps cache URL"

git -C "$REG_DIR" add -A
git -C "$REG_DIR" commit -m "release: install-with-deps 2.0.0"
git init --bare --object-format=sha256 /tmp/install-deps-origin.git
git -C "$REG_DIR" remote add origin /tmp/install-deps-origin.git
git -C "$REG_DIR" push origin "$DEFAULT_BRANCH"

"$IP" link set lo up || true
"$IP" addr add 127.0.0.1/8 dev lo 2>/dev/null || true
if start_static_http_server /tmp/install-deps-cache 18094 \
  /tmp/install-deps-cache-http.log 18094; then
  CACHE_PID=$HTTP_SERVER_PID
  pass "static cache HTTP server started"
else
  CACHE_PID=$HTTP_SERVER_PID
  cat /tmp/install-deps-cache-http.log || true
  fail "static cache HTTP server started"
fi

echo "==> Consumer: install wrapper and dependency closure from cache"
export HOME=/tmp/install-deps-consumer
export USER=depsuser
mkdir -p "$HOME"
$APM registry add --no-verify file:///tmp/install-deps-origin.git \
  --name install-deps-reg \
  --branch "$DEFAULT_BRANCH" > /tmp/install-deps-registry-add.out 2>&1 || {
  cat /tmp/install-deps-registry-add.out
  fail "apm registry add syncs install-deps registry"
}
cat /tmp/install-deps-registry-add.out

delete_store_path "$BASIC_STORE" "install-basic-tool"
delete_store_path "$WRAPPER_STORE" "install-with-deps"
delete_store_path "$DEP_STORE" "install-libfoo"
rm -rf "$HOME/.cache/apm"
mkdir -p "$HOME/.cache/apm"

$APM install install-with-deps install-basic-tool \
  --registry install-deps-reg \
  --dry-run > /tmp/install-deps-dry-run.out 2>&1 || {
  cat /tmp/install-deps-dry-run.out
  fail "apm install --dry-run resolves multi-root package plan"
}
cat /tmp/install-deps-dry-run.out
assert_file_contains /tmp/install-deps-dry-run.out "install-with-deps (2.0.0, install-deps-reg)" \
  "install dry-run plans wrapper root"
assert_file_contains /tmp/install-deps-dry-run.out "install-basic-tool (1.0.0, install-deps-reg)" \
  "install dry-run plans second explicit root"
assert_file_contains /tmp/install-deps-dry-run.out "Additional dependencies" \
  "install dry-run plans dependency section"
assert_file_contains /tmp/install-deps-dry-run.out "install-libfoo (1.0.0, install-deps-reg)" \
  "install dry-run lists automatic dependency"
assert_file_contains /tmp/install-deps-dry-run.out "Dry run -- no changes made" \
  "install dry-run reports no mutation"
assert_file_not_contains /tmp/install-deps-dry-run.out "Downloading 3 NAR" \
  "install dry-run does not download package bodies"
assert_file_not_contains /tmp/install-deps-dry-run.out "Updating profile" \
  "install dry-run does not update profile"
if [ "$(cache_nar_count)" = "0" ]; then
  pass "install dry-run leaves NAR cache empty"
else
  find "$HOME/.cache/apm" -type f -name '*.nar.zst' -print
  fail "install dry-run should not download NAR bodies"
fi
assert_store_missing "$BASIC_STORE" "install-basic-tool"
assert_store_missing "$WRAPPER_STORE" "install-with-deps"
assert_store_missing "$DEP_STORE" "install-libfoo"
if [ ! -e "$PROFILE" ]; then
  pass "install dry-run leaves profile directory absent"
else
  find "$PROFILE" -maxdepth 2 -print
  fail "install dry-run should not initialize profile state"
fi

if kill "$CACHE_PID" 2>/dev/null; then
  pass "static cache HTTP server stopped before failed install"
fi
wait "$CACHE_PID" 2>/dev/null || true
if $APM install install-with-deps install-basic-tool \
  --registry install-deps-reg \
  --yes > /tmp/install-deps-cache-down.out 2>&1; then
  cat /tmp/install-deps-cache-down.out
  fail "apm install should fail while static cache is unavailable"
else
  cat /tmp/install-deps-cache-down.out
  pass "apm install fails while static cache is unavailable"
fi
assert_file_contains /tmp/install-deps-cache-down.out "narinfo" \
  "failed install reports narinfo fetch failure"
assert_file_not_contains /tmp/install-deps-cache-down.out "Updating profile" \
  "failed install does not update profile"
if [ ! -e "$PROFILE" ]; then
  pass "failed install leaves profile directory absent"
else
  find "$PROFILE" -maxdepth 2 -print
  fail "failed install should not initialize profile state"
fi
if [ "$(cache_nar_count)" = "0" ]; then
  pass "failed install leaves NAR cache empty"
else
  find "$HOME/.cache/apm" -type f -name '*.nar.zst' -print
  fail "failed install should not cache package bodies"
fi
assert_store_missing "$BASIC_STORE" "install-basic-tool"
assert_store_missing "$WRAPPER_STORE" "install-with-deps"
assert_store_missing "$DEP_STORE" "install-libfoo"
if start_static_http_server /tmp/install-deps-cache 18094 \
  /tmp/install-deps-cache-http.log 18094; then
  CACHE_PID=$HTTP_SERVER_PID
  pass "static cache HTTP server restarted after failed install"
else
  CACHE_PID=$HTTP_SERVER_PID
  cat /tmp/install-deps-cache-http.log || true
  fail "static cache HTTP server restarted after failed install"
fi

$APM install install-with-deps install-basic-tool \
  --registry install-deps-reg \
  --yes > /tmp/install-deps.out 2>&1 || {
  cat /tmp/install-deps.out
  fail "apm install multiple package roots succeeds"
}
cat /tmp/install-deps.out
assert_file_contains /tmp/install-deps.out "install-with-deps (2.0.0, install-deps-reg)" \
  "multi-root install plans wrapper root"
assert_file_contains /tmp/install-deps.out "install-basic-tool (1.0.0, install-deps-reg)" \
  "multi-root install plans second explicit root"
assert_file_contains /tmp/install-deps.out "Additional dependencies" \
  "multi-root install plans automatic dependency once"
assert_file_contains /tmp/install-deps.out "install-libfoo (1.0.0, install-deps-reg)" \
  "multi-root install lists shared dependency"
assert_file_contains /tmp/install-deps.out "Downloading 3 NAR" \
  "multi-root install downloads both roots and dependency"
assert_file_contains /tmp/install-deps.out "Installed 2 package" \
  "multi-root install reports both requested roots"
assert_store_valid "$BASIC_STORE" "install-basic-tool"
assert_store_valid "$DEP_STORE" "install-libfoo"
assert_store_valid "$WRAPPER_STORE" "install-with-deps"
"$WRAPPER_BIN" > /tmp/install-with-deps-run.out
assert_file_contains /tmp/install-with-deps-run.out "^install-libfoo 1.0.0$" \
  "installed wrapper executes dependency from profile"
"$BASIC_BIN" > /tmp/install-basic-root-run.out
assert_file_contains /tmp/install-basic-root-run.out "^install-basic-tool 1.0.0$" \
  "second explicit root executable runs from profile"
"$DEP_BIN" > /tmp/install-dep-run.out
assert_file_contains /tmp/install-dep-run.out "^install-libfoo 1.0.0$" \
  "dependency executable is active in profile"
assert_file_contains "$PROFILE/meta/$WRAPPER_HASH.json" '"explicit": true' \
  "wrapper metadata is explicit"
assert_file_contains "$PROFILE/meta/$BASIC_HASH.json" '"explicit": true' \
  "second root metadata is explicit"
assert_file_contains "$PROFILE/meta/$DEP_HASH.json" '"explicit": false' \
  "dependency metadata is automatic"
if [ "$(readlink "$PROFILE/current")" = "gen-1" ] && [ "$(generation_count)" = "1" ]; then
  pass "multi-root install with deps creates generation 1"
else
  fail "multi-root install with deps should create gen-1"
fi

echo "==> System package names preserve the existing package set"
mkdir -p /usr/lib/aos/toplevel
printf 'ID=aos\nAOS_MODULE_ABI=1\n' > /usr/lib/aos/toplevel/os-release
$APM registry --system add --no-verify file:///tmp/install-deps-origin.git \
  --name install-deps-reg --branch "$DEFAULT_BRANCH"
$APM install --system install-basic-tool --yes
$APM install --system install-with-deps --yes

SYSTEM_PROFILE=/var/lib/profiles/system-packages
assert_file_contains "$SYSTEM_PROFILE/meta/$BASIC_HASH.json" '"explicit": true' \
  "system name install preserves the earlier package"
assert_file_contains "$SYSTEM_PROFILE/meta/$WRAPPER_HASH.json" '"explicit": true' \
  "system name install adds the requested package"
assert_file_contains "$SYSTEM_PROFILE/meta/$DEP_HASH.json" '"explicit": false' \
  "system name install adds automatic dependencies"
"$SYSTEM_PROFILE/current/bin/install-basic-tool" > /tmp/system-basic-run.out
assert_file_contains /tmp/system-basic-run.out "^install-basic-tool 1.0.0$" \
  "system package executable runs from runtime profile"
if [ -e /var/lib/profiles/image/state.json ] || [ -e /var/lib/profiles/system/state.json ]; then
  fail "ordinary package installation must not create image or configuration generations"
else
  pass "ordinary package installation needs no image authority"
fi

echo "==> Desired-set reconciliation removes omitted packages and orphan dependencies"
printf 'packages = ["install-basic-tool"]\n' > /tmp/system-desired.toml
$APM apply --system --from /tmp/system-desired.toml --yes
assert_file_exists "$SYSTEM_PROFILE/meta/$BASIC_HASH.json" \
  "reconcile retains the desired package"
if [ -e "$SYSTEM_PROFILE/meta/$WRAPPER_HASH.json" ] || \
   [ -e "$SYSTEM_PROFILE/meta/$DEP_HASH.json" ]; then
  fail "reconcile removes omitted root and orphan dependency"
else
  pass "reconcile removes omitted root and orphan dependency"
fi
assert_file_exists "$PROFILE/meta/$WRAPPER_HASH.json" \
  "system reconciliation preserves the personal profile"

if kill "$CACHE_PID" 2>/dev/null; then
  pass "static cache HTTP server stopped"
fi
wait "$CACHE_PID" 2>/dev/null || true

check_fail
}
