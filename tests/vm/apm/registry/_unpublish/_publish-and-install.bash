# Phase 1 of the registry unpublish VM workflow: publish multi-version and
# retirement fixtures, serve static cache, and install retire-tool on consumer.
# Embedded by tests/vm/apm/registry/unpublish.nix after fixture preamble.

APM_STORE_LOG_PREFIX="unpublish"

echo "==> Test: selectively unpublish package versions and platforms"

RETIRE_DEP_HASH=$(basename "$RETIRE_DEP_STORE" | cut -d- -f1)
RETIRE_HASH=$(basename "$RETIRE_STORE" | cut -d- -f1)
MAINTAINER_HOME=/tmp
CONSUMER_HOME=/tmp/unpublish-consumer
APM_CONSUMER_USER=unpublishuser
PROFILE="/var/lib/profiles/per-user/unpublishuser"

# Create registry and publish a package
as_maintainer
create_publish_registry test-reg
REG_DIR="$REG_STORAGE/test-reg"
DEFAULT_BRANCH=$(git -C "$REG_DIR" symbolic-ref --short HEAD)

publish_vm_package "$LEAF_STORE" \
  --name removepkg \
  --version 1.0.0 \
  --platform x86_64-linux \
  --description "Published v1 for unpublish workflow" \
  --license MIT \
  --maintainer test \
  --registry test-reg
publish_vm_package "$ROOT_STORE" \
  --name removepkg \
  --version 2.0.0 \
  --platform x86_64-linux \
  --previous 1.0.0 \
  --description "Published v2 for unpublish workflow" \
  --license MIT \
  --maintainer test \
  --registry test-reg
publish_vm_package "$ROOT_STORE" \
  --name removepkg \
  --version 2.0.0 \
  --platform aarch64-linux \
  --previous 1.0.0 \
  --description "Published v2 for unpublish workflow" \
  --license MIT \
  --maintainer test \
  --registry test-reg
publish_vm_package "$RETIRE_DEP_STORE" \
  --name retire-dep \
  --version 1.0.0 \
  --platform x86_64-linux \
  --description "Dependency that remains after retire-tool is unpublished" \
  --license MIT \
  --maintainer test \
  --registry test-reg
publish_vm_package "$RETIRE_STORE" \
  --name retire-tool \
  --version 1.0.0 \
  --platform x86_64-linux \
  --description "Installed package retired by unpublish workflow" \
  --license MIT \
  --maintainer test \
  --registry test-reg

# Verify package exists
assert_file_exists "$REG_DIR/packages/r/removepkg.toml" \
  "package TOML exists before unpublish"
assert_file_exists "$REG_DIR/packages/r/retire-tool.toml" \
  "consumer package TOML exists before unpublish"
assert_file_contains "$REG_DIR/store/$(printf %.2s "$RETIRE_HASH")/$RETIRE_HASH" "$RETIRE_DEP_HASH" \
  "consumer package store record lists dependency edge"
$APR show removepkg --registry test-reg --raw > /tmp/unpublish-before.toml 2>&1 || {
  cat /tmp/unpublish-before.toml
  fail "apr show --raw reports initial multi-version package"
}
assert_file_contains /tmp/unpublish-before.toml 'version = "1.0.0"' \
  "initial package contains v1"
assert_file_contains /tmp/unpublish-before.toml 'version = "2.0.0"' \
  "initial package contains v2"
assert_file_contains /tmp/unpublish-before.toml 'x86_64-linux' \
  "initial package contains x86_64 platform"
assert_file_contains /tmp/unpublish-before.toml 'aarch64-linux' \
  "initial package contains aarch64 platform"
$APR packages --registry test-reg --platform aarch64-linux \
  > /tmp/unpublish-packages-aarch64-before.out 2>&1 || {
  cat /tmp/unpublish-packages-aarch64-before.out
  fail "apr packages --platform sees aarch64 package before unpublish"
}
assert_file_contains /tmp/unpublish-packages-aarch64-before.out \
  "removepkg 2.0.0" \
  "aarch64 platform filter sees v2 before unpublish"

$APR cache generate \
  --registry test-reg \
  --output /tmp/unpublish-cache \
  --cache-url http://127.0.0.1:18109 \
  --priority 53 \
  --no-commit > /tmp/unpublish-cache-generate.out 2>&1 || {
  cat /tmp/unpublish-cache-generate.out
  fail "apr cache generate writes consumer unpublish cache"
}
cat /tmp/unpublish-cache-generate.out
assert_file_exists "/tmp/unpublish-cache/$RETIRE_HASH.narinfo" \
  "static cache has retire-tool narinfo"
assert_file_exists "/tmp/unpublish-cache/$RETIRE_DEP_HASH.narinfo" \
  "static cache has retire-dep narinfo"
git -C "$REG_DIR" add -A
git -C "$REG_DIR" commit -m "registry: publish unpublish consumer cache"
git init --bare --object-format=sha256 /tmp/unpublish-origin.git
git -C "$REG_DIR" remote add origin /tmp/unpublish-origin.git
git -C "$REG_DIR" push origin "$DEFAULT_BRANCH"

"$IP" link set lo up || true
"$IP" addr add 127.0.0.1/8 dev lo 2>/dev/null || true
PYTHONUNBUFFERED=1 python3 -m http.server 18109 --bind 127.0.0.1 \
  --directory /tmp/unpublish-cache > /tmp/unpublish-cache-http.log 2>&1 &
CACHE_PID=$!
if wait_for_cache_server 18109; then
  pass "static cache HTTP server started"
else
  cat /tmp/unpublish-cache-http.log || true
  fail "static cache HTTP server started"
fi

echo "==> Consumer: install package before maintainer unpublishes it"
as_consumer
# The unpublish producer registry is unsigned (created without a trust
# key); signed metadata is now required by default on sync, so opt this
# consumer out of signature verification with --no-verify.
$APM registry add file:///tmp/unpublish-origin.git \
  --name test-reg \
  --branch "$DEFAULT_BRANCH" \
  --no-verify > /tmp/unpublish-registry-add.out 2>&1 || {
  cat /tmp/unpublish-registry-add.out
  fail "apm registry add syncs unpublish registry"
}
cat /tmp/unpublish-registry-add.out
delete_store_path "$RETIRE_STORE" "retire-tool"
delete_store_path "$RETIRE_DEP_STORE" "retire-dep"
rm -rf "$HOME/.cache/apm"
mkdir -p "$HOME/.cache/apm"
$APM install retire-tool --registry test-reg --yes \
  > /tmp/unpublish-install-retire-tool.out 2>&1 || {
  cat /tmp/unpublish-install-retire-tool.out
  fail "apm install downloads retire-tool before unpublish"
}
cat /tmp/unpublish-install-retire-tool.out
assert_file_contains /tmp/unpublish-install-retire-tool.out "Downloading" \
  "apm install downloads retire-tool closure"
assert_store_valid "$RETIRE_STORE" "retire-tool"
assert_store_valid "$RETIRE_DEP_STORE" "retire-dep"
"$PROFILE/current/bin/retire-tool" > /tmp/unpublish-retire-tool-run-before.out
assert_file_contains /tmp/unpublish-retire-tool-run-before.out \
  "^retire-tool 1.0.0 via retire-dep 1.0.0$" \
  "installed retire-tool executable runs before unpublish"
$APM list --installed > /tmp/unpublish-installed-before.out 2>&1 || {
  cat /tmp/unpublish-installed-before.out
  fail "apm list --installed sees retire-tool before unpublish"
}
assert_file_contains /tmp/unpublish-installed-before.out "retire-tool/test-reg 1.0.0" \
  "installed list reports retire-tool before unpublish"
