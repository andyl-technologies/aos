# Download-only and corrupted-cache repair VM test body (run_download_only_package).
# Embedded by tests/vm/apm/packages/download-reinstall.nix after fixture preamble.

run_download_only_package() {
APM_STORE_LOG_PREFIX="download"

echo "==> Test: real apm install --download-only downloads without activation"

DEP_HASH=$(basename "$DEP_STORE" | cut -d- -f1)
WRAPPER_HASH=$(basename "$WRAPPER_STORE" | cut -d- -f1)
PROFILE="/var/lib/profiles/per-user/downloaduser"
APM_CACHE_HTTP_LOG="/tmp/download-cache-http.log"

mount -o remount,rw / || true
assert_store_valid "$DEP_STORE" "download-only dependency"
assert_store_valid "$WRAPPER_STORE" "download-only wrapper"
nix-store -q --references "$WRAPPER_STORE" > /tmp/download-wrapper-refs.out
assert_file_contains /tmp/download-wrapper-refs.out "$DEP_STORE" \
  "download-only wrapper has a real Nix reference to dependency"

echo "==> Maintainer: publish download-only wrapper and static cache"
create_publish_registry download-reg
REG_DIR="$REG_STORAGE/download-reg"
DEFAULT_BRANCH=$(git -C "$REG_DIR" symbolic-ref --short HEAD)
publish_vm_package "$DEP_STORE" \
  --name idempkg \
  --version 1.0.0 \
  --description "Shared dependency for download-only workflow" \
  --license MIT \
  --maintainer download-workflow@example.invalid \
  --registry download-reg \
  --no-commit
publish_vm_package "$WRAPPER_STORE" \
  --name download-only-wrapper \
  --version 1.0.0 \
  --description "Wrapper for download-only workflow" \
  --license MIT \
  --maintainer download-workflow@example.invalid \
  --registry download-reg \
  --no-commit
assert_file_contains "$REG_DIR/store/$(printf %.2s "$WRAPPER_HASH")/$WRAPPER_HASH" \
  "$DEP_HASH" "published wrapper metadata records dependency"
assert_file_contains "$REG_DIR/store/$(printf %.2s "$WRAPPER_HASH")/$WRAPPER_HASH" \
  "$DEP_HASH" "published wrapper closure records dependency"

$APR cache generate \
  --registry download-reg \
  --output /tmp/download-cache \
  --cache-url http://127.0.0.1:18089 \
  --priority 49 \
  --no-commit
assert_file_exists "/tmp/download-cache/$DEP_HASH.narinfo" \
  "static cache has dependency narinfo"
assert_file_exists "/tmp/download-cache/$WRAPPER_HASH.narinfo" \
  "static cache has wrapper narinfo"

git -C "$REG_DIR" add -A
git -C "$REG_DIR" commit -m "release: download-only workflow package"
git init --bare --object-format=sha256 /tmp/download-origin.git
git -C "$REG_DIR" remote add origin /tmp/download-origin.git
git -C "$REG_DIR" push origin "$DEFAULT_BRANCH"

"$IP" link set lo up || true
"$IP" addr add 127.0.0.1/8 dev lo 2>/dev/null || true
PYTHONUNBUFFERED=1 python3 -m http.server 18089 --bind 127.0.0.1 \
  --directory /tmp/download-cache > /tmp/download-cache-http.log 2>&1 &
CACHE_PID=$!
if wait_for_cache_server 18089; then
  pass "static cache HTTP server started"
else
  cat /tmp/download-cache-http.log || true
  fail "static cache HTTP server started"
fi

echo "==> Consumer: download closure without importing or activating"
export HOME=/tmp/download-consumer
export USER=downloaduser
mkdir -p "$HOME"
$APM registry add --no-verify file:///tmp/download-origin.git \
  --name download-reg \
  --branch "$DEFAULT_BRANCH" > /tmp/download-registry-add.out 2>&1 || {
  cat /tmp/download-registry-add.out
  fail "apm registry add syncs download registry"
}
cat /tmp/download-registry-add.out

delete_store_path "$WRAPPER_STORE" "download-only-wrapper"
delete_store_path "$DEP_STORE" "idempkg"
rm -rf "$HOME/.cache/apm"
mkdir -p "$HOME/.cache/apm"
$APM install download-only-wrapper \
  --registry download-reg \
  --download-only \
  --yes > /tmp/download-only.out 2>&1 || {
  cat /tmp/download-only.out
  fail "apm install --download-only succeeds"
}
cat /tmp/download-only.out
assert_file_contains /tmp/download-only.out "packages will be downloaded" \
  "download-only reports download plan"
assert_file_contains /tmp/download-only.out "Downloading 2 NAR" \
  "download-only downloads wrapper closure"
assert_file_contains /tmp/download-only.out "no profile changes made" \
  "download-only reports no profile mutation"
assert_file_not_contains /tmp/download-only.out "Importing packages" \
  "download-only does not import packages"
assert_file_not_contains /tmp/download-only.out "Updating profile" \
  "download-only does not update profile"
if [ "$(cache_nar_count)" = "2" ]; then
  pass "download-only leaves two NARs in user cache"
else
  fail "download-only should leave two NARs in user cache"
fi
if [ "$(cache_nar_http_get_count)" = "2" ]; then
  pass "download-only fetches exactly two NAR bodies"
else
  cat /tmp/download-cache-http.log || true
  fail "download-only should fetch exactly two NAR bodies"
fi
assert_store_missing "$WRAPPER_STORE" "download-only-wrapper"
assert_store_missing "$DEP_STORE" "idempkg"
if [ "$(generation_count)" = "0" ] && [ ! -e "$PROFILE/current" ]; then
  pass "download-only creates no profile generation"
else
  fail "download-only should not create profile generation"
fi
if [ ! -e "$PROFILE" ]; then
  pass "download-only leaves profile directory absent"
else
  find "$PROFILE" -maxdepth 2 -print
  fail "download-only should not initialize profile state"
fi

echo "==> Consumer: normal install after download-only activates package"
NAR_GETS_BEFORE_INSTALL=$(cache_nar_http_get_count)
$APM install download-only-wrapper --registry download-reg --yes > /tmp/download-install.out 2>&1 || {
  cat /tmp/download-install.out
  fail "normal apm install after download-only succeeds"
}
cat /tmp/download-install.out
assert_file_contains /tmp/download-install.out "Installed 1 package" \
  "normal install creates profile generation after download-only"
assert_store_valid "$WRAPPER_STORE" "download-only-wrapper"
assert_store_valid "$DEP_STORE" "idempkg"
"$PROFILE/current/bin/download-only-wrapper" > /tmp/download-wrapper-run.out
assert_file_contains /tmp/download-wrapper-run.out "^idempkg 1.0.0$" \
  "download-only wrapper executable runs after normal install"
if [ "$(cache_nar_http_get_count)" = "$NAR_GETS_BEFORE_INSTALL" ]; then
  pass "normal install after download-only reuses cached NAR bodies"
else
  cat /tmp/download-cache-http.log || true
  fail "normal install after download-only should not refetch NAR bodies"
fi
if [ "$(readlink "$PROFILE/current")" = "gen-1" ] && [ "$(generation_count)" = "1" ]; then
  pass "normal install after download-only creates generation 1"
else
  fail "normal install after download-only should create gen-1"
fi

echo "==> Consumer: corrupt one prefetched NAR and repair during install"
rm -rf "$PROFILE"
delete_store_path "$WRAPPER_STORE" "download-only-wrapper-reset"
delete_store_path "$DEP_STORE" "idempkg-reset"
export HOME=/tmp/download-corrupt-consumer
export USER=downloadcorrupt
PROFILE="/var/lib/profiles/per-user/downloadcorrupt"
mkdir -p "$HOME"
$APM registry add --no-verify file:///tmp/download-origin.git \
  --name download-reg \
  --branch "$DEFAULT_BRANCH" > /tmp/download-corrupt-registry-add.out 2>&1 || {
  cat /tmp/download-corrupt-registry-add.out
  fail "apm registry add syncs download registry for corrupt-cache consumer"
}
cat /tmp/download-corrupt-registry-add.out

rm -rf "$HOME/.cache/apm"
mkdir -p "$HOME/.cache/apm"
$APM install download-only-wrapper \
  --registry download-reg \
  --download-only \
  --yes > /tmp/download-corrupt-prefetch.out 2>&1 || {
  cat /tmp/download-corrupt-prefetch.out
  fail "apm install --download-only succeeds before corrupting cache"
}
cat /tmp/download-corrupt-prefetch.out
if [ "$(cache_nar_count)" = "2" ]; then
  pass "corrupt-cache consumer prefetches two NARs"
else
  fail "corrupt-cache consumer should prefetch two NARs"
fi
CORRUPT_NAR=$(find "$HOME/.cache/apm" -type f -name '*.nar.zst' | sort | head -n 1)
if [ -n "$CORRUPT_NAR" ]; then
  printf '%s\n' "corrupted cached NAR" > "$CORRUPT_NAR"
  pass "test corrupted one cached NAR"
else
  fail "test should find a cached NAR to corrupt"
fi
assert_store_missing "$WRAPPER_STORE" "download-only-wrapper"
assert_store_missing "$DEP_STORE" "idempkg"

NAR_GETS_BEFORE_CORRUPT_INSTALL=$(cache_nar_http_get_count)
EXPECTED_NAR_GETS_AFTER_CORRUPT_INSTALL=$((NAR_GETS_BEFORE_CORRUPT_INSTALL + 1))
$APM install download-only-wrapper --registry download-reg --yes \
  > /tmp/download-corrupt-install.out 2>&1 || {
  cat /tmp/download-corrupt-install.out
  fail "normal install repairs one corrupted cached NAR"
}
cat /tmp/download-corrupt-install.out
assert_file_contains /tmp/download-corrupt-install.out "Installed 1 package" \
  "corrupt-cache install creates profile generation"
assert_store_valid "$WRAPPER_STORE" "download-only-wrapper"
assert_store_valid "$DEP_STORE" "idempkg"
"$PROFILE/current/bin/download-only-wrapper" > /tmp/download-corrupt-run.out
assert_file_contains /tmp/download-corrupt-run.out "^idempkg 1.0.0$" \
  "corrupt-cache repaired install executes wrapper"
if [ "$(cache_nar_http_get_count)" = "$EXPECTED_NAR_GETS_AFTER_CORRUPT_INSTALL" ]; then
  pass "corrupt-cache install redownloads only the stale NAR body"
else
  cat /tmp/download-cache-http.log || true
  fail "corrupt-cache install should redownload exactly one stale NAR body"
fi
if [ "$(cache_nar_count)" = "2" ]; then
  pass "corrupt-cache install leaves repaired NAR cache complete"
else
  fail "corrupt-cache install should leave two cached NAR files"
fi

if kill "$CACHE_PID" 2>/dev/null; then
  pass "static cache HTTP server stopped"
fi
wait "$CACHE_PID" 2>/dev/null || true

check_fail
}
