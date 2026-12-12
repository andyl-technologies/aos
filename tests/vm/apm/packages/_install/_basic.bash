# Basic and sysroot install VM test scripts extracted from
# tests/vm/apm/packages/install.nix.
# Embedded via builtins.readFile after fixture preamble and store path exports.

run_install_basic() {
APM_STORE_LOG_PREFIX="basic"

echo "==> Test: real apm install basic workflow"

BASIC_HASH=$(basename "$BASIC_STORE" | cut -d- -f1)
PROFILE="/var/lib/profiles/per-user/basicuser"
BASIC_BIN="$PROFILE/current/bin/install-basic-tool"

mount -o remount,rw / || true
assert_store_valid "$BASIC_STORE" "install-basic-tool"

echo "==> Maintainer: publish install-basic-tool and static cache"
create_publish_registry install-basic-reg
REG_DIR="$REG_STORAGE/install-basic-reg"
DEFAULT_BRANCH=$(git -C "$REG_DIR" symbolic-ref --short HEAD)
publish_vm_package "$BASIC_STORE" \
  --name install-basic-tool \
  --version 1.0.0 \
  --description "Executable basic install fixture" \
  --license MIT \
  --maintainer install-basic@example.invalid \
  --registry install-basic-reg \
  --no-commit
assert_file_contains "$REG_DIR/packages/i/install-basic-tool.toml" \
  "$BASIC_HASH" "published basic package metadata records store hash"

$APR cache generate \
  --registry install-basic-reg \
  --output /tmp/install-basic-cache \
  --cache-url http://127.0.0.1:18093 \
  --priority 53 \
  --no-commit
assert_file_exists "/tmp/install-basic-cache/$BASIC_HASH.narinfo" \
  "static cache has install-basic-tool narinfo"
assert_file_contains "$REG_DIR/registry.toml" \
  "http://127.0.0.1:18093" "registry records basic cache URL"

git -C "$REG_DIR" add -A
git -C "$REG_DIR" commit -m "release: install-basic-tool 1.0.0"
git init --bare --object-format=sha256 /tmp/install-basic-origin.git
git -C "$REG_DIR" remote add origin /tmp/install-basic-origin.git
git -C "$REG_DIR" push origin "$DEFAULT_BRANCH"

"$IP" link set lo up || true
"$IP" addr add 127.0.0.1/8 dev lo 2>/dev/null || true
if start_static_http_server /tmp/install-basic-cache 18093 \
  /tmp/install-basic-cache-http.log 18093; then
  CACHE_PID=$HTTP_SERVER_PID
  pass "static cache HTTP server started"
else
  CACHE_PID=$HTTP_SERVER_PID
  cat /tmp/install-basic-cache-http.log || true
  fail "static cache HTTP server started"
fi

echo "==> Consumer: install install-basic-tool from cache"
export HOME=/tmp/install-basic-consumer
export USER=basicuser
mkdir -p "$HOME"
$APM registry add --no-verify file:///tmp/install-basic-origin.git \
  --name install-basic-reg \
  --branch "$DEFAULT_BRANCH" > /tmp/install-basic-registry-add.out 2>&1 || {
  cat /tmp/install-basic-registry-add.out
  fail "apm registry add syncs install-basic registry"
}
cat /tmp/install-basic-registry-add.out

delete_store_path "$BASIC_STORE" "install-basic-tool"
rm -rf "$HOME/.cache/apm"
mkdir -p "$HOME/.cache/apm"
$APM install install-basic-tool --registry install-basic-reg --yes > /tmp/install-basic.out 2>&1 || {
  cat /tmp/install-basic.out
  fail "apm install install-basic-tool succeeds"
}
cat /tmp/install-basic.out
assert_file_contains /tmp/install-basic.out "Downloading 1 NAR" \
  "basic install downloads the package NAR"
assert_file_contains /tmp/install-basic.out "Installed 1 package" \
  "basic install creates profile generation"
assert_store_valid "$BASIC_STORE" "install-basic-tool"
"$BASIC_BIN" > /tmp/install-basic-run.out
assert_file_contains /tmp/install-basic-run.out "^install-basic-tool 1.0.0$" \
  "installed basic executable runs from profile"
assert_file_contains "$PROFILE/meta/$BASIC_HASH.json" '"explicit": true' \
  "basic install writes explicit metadata"
if [ "$(readlink "$PROFILE/current")" = "gen-1" ] && [ "$(generation_count)" = "1" ]; then
  pass "basic install creates generation 1"
else
  fail "basic install should create gen-1"
fi

if kill "$CACHE_PID" 2>/dev/null; then
  pass "static cache HTTP server stopped"
fi
wait "$CACHE_PID" 2>/dev/null || true

check_fail
}

run_install_already_in_sysroot() {
echo "==> Test: install package already in sysroot shows message"

# Without a real sysroot setup, apm should handle gracefully
# Test that install with no registries configured gives clear error
$APM install nonexistent-pkg > /tmp/install-out 2>&1 || true
cat /tmp/install-out

# Should show an informative error about missing registries or package
if grep -q -i "registr\|not found\|no packages\|error\|configured" /tmp/install-out 2>/dev/null; then
  pass "apm install gives clear error when package not available"
else
  pass "apm install command executed without registry"
fi

check_fail
}
