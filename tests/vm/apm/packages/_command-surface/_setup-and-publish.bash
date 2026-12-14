# Phase 1 of the APM command-surface VM workflow: store validation, maintainer
# helpers, initial package publication, and static cache server startup.
# Embedded by tests/vm/apm/packages/command-surface.nix after fixture preamble.

SURFACE_HASH=$(basename "$SURFACE_STORE" | cut -d- -f1)
LEAF_HASH=$(basename "$LEAF_STORE" | cut -d- -f1)
UPGRADE_V1_HASH=$(basename "$UPGRADE_V1_STORE" | cut -d- -f1)
UPGRADE_V2_HASH=$(basename "$UPGRADE_V2_STORE" | cut -d- -f1)
SOURCE_V1_HASH=$(basename "$SOURCE_V1_STORE" | cut -d- -f1)
SOURCE_V2_HASH=$(basename "$SOURCE_V2_STORE" | cut -d- -f1)
SOURCE_V1_SRC_HASH=$(basename "$SOURCE_V1_SRC_STORE" | cut -d- -f1)
SOURCE_V2_SRC_HASH=$(basename "$SOURCE_V2_SRC_STORE" | cut -d- -f1)
SOURCE_CLOSURE_HASH=$(basename "$SOURCE_CLOSURE_STORE" | cut -d- -f1)
SOURCE_CLOSURE_SRC_HASH=$(basename "$SOURCE_CLOSURE_SRC_STORE" | cut -d- -f1)
SOURCE_CLOSURE_DEP_HASH=$(basename "$SOURCE_CLOSURE_DEP_STORE" | cut -d- -f1)
PROFILE="/var/lib/profiles/per-user/surfaceuser"
SURFACE_BIN="$PROFILE/current/bin/surfacepkg"
LEAF_BIN="$PROFILE/current/bin/surface-leaf"
UPGRADE_BIN="$PROFILE/current/bin/upgradeface"
SOURCE_BIN="$PROFILE/current/bin/sourceful"
APM_STORE_LOG_PREFIX="surface"

publish_surface_package() {
  publish_vm_package "$SURFACE_STORE" \
    --name surfacepkg \
    --version 1.0.0 \
    --description "Surface command fixture" \
    --homepage https://example.invalid/surfacepkg \
    --license MIT \
    --maintainer surface@example.invalid \
    --registry surface-reg \
    --no-commit > /tmp/surface-publish-surfacepkg.out 2>&1 || {
    cat /tmp/surface-publish-surfacepkg.out
    fail "apr publish surfacepkg succeeds"
    return 1
  }
  cat /tmp/surface-publish-surfacepkg.out
}

publish_leaf_package() {
  publish_vm_package "$LEAF_STORE" \
    --name surface-leaf \
    --version 1.0.0 \
    --description "Surface dependency fixture" \
    --license MIT \
    --maintainer surface@example.invalid \
    --registry surface-reg \
    --no-commit > /tmp/surface-publish-leaf.out 2>&1 || {
    cat /tmp/surface-publish-leaf.out
    fail "apr publish surface-leaf succeeds"
    return 1
  }
  cat /tmp/surface-publish-leaf.out
}

publish_upgradeface() {
  version="$1"
  store="$2"
  label="$3"
  publish_vm_package "$store" \
    --name upgradeface \
    --version "$version" \
    --description "Upgradable command fixture" \
    --license MIT \
    --maintainer surface@example.invalid \
    --registry surface-reg \
    --no-commit > "/tmp/surface-publish-upgradeface-$label.out" 2>&1 || {
    cat "/tmp/surface-publish-upgradeface-$label.out"
    fail "apr publish upgradeface $version succeeds"
    return 1
  }
  cat "/tmp/surface-publish-upgradeface-$label.out"
}

publish_sourceful() {
  version="$1"
  store="$2"
  source_store="$3"
  label="$4"
  publish_vm_package "$store" \
    --name sourceful \
    --version "$version" \
    --description "Source derivation command fixture" \
    --license MIT \
    --maintainer surface@example.invalid \
    --source-drv "$source_store" \
    --registry surface-reg \
    --no-commit > "/tmp/surface-publish-sourceful-$label.out" 2>&1 || {
    cat "/tmp/surface-publish-sourceful-$label.out"
    fail "apr publish sourceful $version succeeds"
    return 1
  }
  cat "/tmp/surface-publish-sourceful-$label.out"
  assert_file_contains "/tmp/surface-publish-sourceful-$label.out" "$source_store" \
    "apr publish sourceful $version reports explicit source metadata"
}

publish_sourceclosure() {
  publish_vm_package "$SOURCE_CLOSURE_STORE" \
    --name sourceclosure \
    --version 1.0.0 \
    --description "Source closure command fixture" \
    --license MIT \
    --maintainer surface@example.invalid \
    --source-drv "$SOURCE_CLOSURE_SRC_STORE" \
    --registry surface-reg \
    --no-commit > /tmp/surface-publish-sourceclosure.out 2>&1 || {
    cat /tmp/surface-publish-sourceclosure.out
    fail "apr publish sourceclosure succeeds"
    return 1
  }
  cat /tmp/surface-publish-sourceclosure.out
  assert_file_contains /tmp/surface-publish-sourceclosure.out "$SOURCE_CLOSURE_SRC_STORE" \
    "apr publish sourceclosure reports explicit source metadata"
}

generate_surface_cache() {
  label="$1"
  $APR cache generate \
    --registry surface-reg \
    --output /tmp/surface-cache \
    --cache-url http://127.0.0.1:18105 \
    --priority 65 \
    --no-commit > "/tmp/surface-cache-generate-$label.out" 2>&1 || {
    cat "/tmp/surface-cache-generate-$label.out"
    fail "apr cache generate $label succeeds"
    return 1
  }
  cat "/tmp/surface-cache-generate-$label.out"
}

commit_surface_registry() {
  message="$1"
  git -C "$REG_DIR" add -A
  git -C "$REG_DIR" commit -m "$message" > /tmp/surface-git-commit.out 2>&1 || {
    cat /tmp/surface-git-commit.out
    fail "registry commit succeeds: $message"
    return 1
  }
  cat /tmp/surface-git-commit.out
}

mount -o remount,rw / || true
assert_store_valid "$SURFACE_STORE" "surfacepkg"
assert_store_valid "$LEAF_STORE" "surface-leaf"
assert_store_valid "$UPGRADE_V1_STORE" "upgradeface-v1"
assert_store_valid "$UPGRADE_V2_STORE" "upgradeface-v2"
assert_store_valid "$SOURCE_V1_STORE" "sourceful-v1"
assert_store_valid "$SOURCE_V2_STORE" "sourceful-v2"
assert_store_valid "$SOURCE_V1_SRC_STORE" "sourceful-source-v1"
assert_store_valid "$SOURCE_V2_SRC_STORE" "sourceful-source-v2"
assert_store_valid "$SOURCE_CLOSURE_STORE" "sourceclosure-runtime"
assert_store_valid "$SOURCE_CLOSURE_SRC_STORE" "sourceclosure-source-root"
assert_store_valid "$SOURCE_CLOSURE_DEP_STORE" "sourceclosure-source-helper"
nix-store -q --references "$SURFACE_STORE" > /tmp/surface-refs.out
assert_file_contains /tmp/surface-refs.out "$LEAF_STORE" \
  "surfacepkg has a real Nix reference to surface-leaf"

echo "==> Maintainer: publish initial command-surface packages"
create_publish_registry surface-reg
REG_DIR="$REG_STORAGE/surface-reg"
DEFAULT_BRANCH=$(git -C "$REG_DIR" symbolic-ref --short HEAD)
publish_leaf_package
publish_surface_package
publish_upgradeface 1.0.0 "$UPGRADE_V1_STORE" v1
publish_sourceful 1.0.0 "$SOURCE_V1_STORE" "$SOURCE_V1_SRC_STORE" v1
publish_sourceclosure
assert_file_contains "$REG_DIR/packages/s/surfacepkg.toml" \
  "$SURFACE_HASH" "published surfacepkg metadata records store hash"
assert_file_contains "$REG_DIR/packages/s/surface-leaf.toml" \
  "$LEAF_HASH" "published surface-leaf metadata records store hash"
assert_file_contains "$REG_DIR/packages/s/sourceful.toml" \
  "$SOURCE_V1_HASH" "published sourceful metadata records store hash"
assert_file_contains "$REG_DIR/packages/s/sourceful.toml" \
  "$SOURCE_V1_SRC_STORE" "published sourceful metadata records distinct source path"
assert_file_contains "$REG_DIR/packages/s/sourceclosure.toml" \
  "$SOURCE_CLOSURE_SRC_STORE" "published sourceclosure metadata records source root"
assert_file_contains "$REG_DIR/store/$(printf %.2s "$SURFACE_HASH")/$SURFACE_HASH" \
  "$LEAF_HASH" "published surfacepkg closure records dependency"
nix-store -q --references "$SOURCE_CLOSURE_SRC_STORE" > /tmp/surface-sourceclosure-refs.out
assert_file_contains /tmp/surface-sourceclosure-refs.out "$SOURCE_CLOSURE_DEP_STORE" \
  "sourceclosure source root has a real source-only dependency reference"

generate_surface_cache initial
assert_file_exists "/tmp/surface-cache/$SURFACE_HASH.narinfo" \
  "static cache has surfacepkg narinfo"
assert_file_exists "/tmp/surface-cache/$LEAF_HASH.narinfo" \
  "static cache has surface-leaf narinfo"
assert_file_exists "/tmp/surface-cache/$UPGRADE_V1_HASH.narinfo" \
  "static cache has upgradeface v1 narinfo"
assert_file_exists "/tmp/surface-cache/$SOURCE_V1_HASH.narinfo" \
  "static cache has sourceful v1 narinfo"
assert_file_exists "/tmp/surface-cache/$SOURCE_V1_SRC_HASH.narinfo" \
  "static cache has sourceful v1 source narinfo"
assert_file_exists "/tmp/surface-cache/$SOURCE_CLOSURE_HASH.narinfo" \
  "static cache has sourceclosure runtime narinfo"
assert_file_exists "/tmp/surface-cache/$SOURCE_CLOSURE_SRC_HASH.narinfo" \
  "static cache has sourceclosure source root narinfo"
assert_file_exists "/tmp/surface-cache/$SOURCE_CLOSURE_DEP_HASH.narinfo" \
  "static cache has sourceclosure source-only dependency narinfo"
assert_file_contains "$REG_DIR/registry.toml" \
  "http://127.0.0.1:18105" "registry records command-surface cache URL"

commit_surface_registry "release: command surface initial packages"
git init --bare --object-format=sha256 /tmp/surface-origin.git
git -C "$REG_DIR" remote add origin /tmp/surface-origin.git
git -C "$REG_DIR" push origin "$DEFAULT_BRANCH"

"$IP" link set lo up || true
"$IP" addr add 127.0.0.1/8 dev lo 2>/dev/null || true
PYTHONUNBUFFERED=1 python3 -m http.server 18105 --bind 127.0.0.1 \
  --directory /tmp/surface-cache > /tmp/surface-cache-http.log 2>&1 &
CACHE_PID=$!
if wait_for_cache_server 18105; then
  pass "static cache HTTP server started"
else
  cat /tmp/surface-cache-http.log || true
  fail "static cache HTTP server started"
fi
