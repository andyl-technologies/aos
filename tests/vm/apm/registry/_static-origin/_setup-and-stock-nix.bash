# Phase 1 of the static-origin closure VM workflow: signed release upload,
# HTTP origin startup, and stock Nix signed closure copy verification.
# Embedded by tests/vm/apm/registry/static-origin.nix after fixture preamble.

APM_STORE_LOG_PREFIX="static-release"

echo "==> Test: release upload serves a complete closure to a fresh consumer"

LEAF_HASH=$(basename "$LEAF_STORE" | cut -d- -f1)
ROOT_HASH=$(basename "$ROOT_STORE" | cut -d- -f1)
ROOT_SOURCE_HASH=$(basename "$ROOT_SOURCE_STORE" | cut -d- -f1)
LEAF_V2_HASH=$(basename "$LEAF_V2_STORE" | cut -d- -f1)
ROOT_V2_HASH=$(basename "$ROOT_V2_STORE" | cut -d- -f1)
ROOT_V2_SOURCE_HASH=$(basename "$ROOT_V2_SOURCE_STORE" | cut -d- -f1)
PROFILE="/var/lib/profiles/per-user/staticreleaseuser"
APM_CACHE_HTTP_LOG="/tmp/static-release-http.log"

wait_for_static_origin() {
  for _i in 1 2 3 4 5 6 7 8 9 10; do
    if curl -sf http://127.0.0.1:18120/HEAD >/dev/null \
      && curl -sf http://127.0.0.1:18120/nix-cache-info >/dev/null; then
      return 0
    fi
    sleep 1
  done
  return 1
}

mount -o remount,rw / || true
assert_store_valid "$LEAF_STORE" "closure-leaf"
assert_store_valid "$ROOT_STORE" "closure-root"
nix-store -q --references "$ROOT_STORE" > /tmp/static-release-root-refs.out
assert_file_contains /tmp/static-release-root-refs.out "$LEAF_STORE" \
  "release root has a real Nix reference to closure-leaf"

ssh-keygen -q -t ed25519 -N "" -f /tmp/static-release-key
STATIC_RELEASE_PUBLIC=$(cut -d ' ' -f2 < /tmp/static-release-key.pub)
STATIC_RELEASE_TRUST_KEY="static-release-reg:Ed25519:$STATIC_RELEASE_PUBLIC"
$APR create static-release-reg \
  --trust-key "$STATIC_RELEASE_TRUST_KEY" \
  --key /tmp/static-release-key
REG_DIR="$REG_STORAGE/static-release-reg"
register_publish_key static-release-reg initial /tmp/static-release-key
DEFAULT_BRANCH=$(git -C "$REG_DIR" symbolic-ref --short HEAD)
assert_file_contains "$REG_DIR/keys.toml" "$STATIC_RELEASE_TRUST_KEY" \
  "registry records static release trust key"
nix --extra-experimental-features nix-command key generate-secret \
  --key-name static-release-cache > /tmp/static-release-cache.sec
TRUSTED_PUBLIC_KEY=$(nix --extra-experimental-features nix-command \
  key convert-secret-to-public < /tmp/static-release-cache.sec)

$APR release 1.0.0 \
  --registry static-release-reg \
  --store-path "$ROOT_STORE" \
  --name static-closure \
  --description "Static release closure fixture" \
  --license MIT \
  --maintainer static-release@example.invalid \
  --source-drv "$ROOT_SOURCE_STORE" \
  --key-id initial \
  --cache-key /tmp/static-release-cache.sec \
  --cache-url http://127.0.0.1:18120 \
  --upload-url file:///tmp/static-release-origin \
  > /tmp/static-release.out 2>&1 || {
  cat /tmp/static-release.out
  fail "apr release uploads static origin and cache"
}
cat /tmp/static-release.out
assert_file_contains /tmp/static-release.out "Created signed tag '1.0.0'" \
  "apr release creates signed tag for uploaded origin"
assert_file_contains /tmp/static-release.out "Generated static cache" \
  "apr release generates a static cache"
assert_file_contains /tmp/static-release.out "Uploaded" \
  "apr release uploads static origin files"
assert_file_contains /tmp/static-release.out "Released static-release-reg 1.0.0" \
  "apr release completes uploaded static origin workflow"
assert_file_contains /tmp/static-release.out "Source drv: $ROOT_SOURCE_STORE" \
  "apr release reports explicit source provenance"
assert_file_contains "$REG_DIR/packages/s/static-closure.toml" \
  "source_drv = \"$ROOT_SOURCE_STORE\"" \
  "release metadata records v1 source provenance"
assert_file_contains "$REG_DIR/packages/s/static-closure.toml" \
  'source_nar_hash = "sha256:' "release metadata records v1 source NAR hash"

assert_file_exists "/tmp/static-release-origin/$ROOT_HASH.narinfo" \
  "release cache has root narinfo"
assert_file_exists "/tmp/static-release-origin/$LEAF_HASH.narinfo" \
  "release cache has unpublished dependency narinfo"
assert_file_exists "/tmp/static-release-origin/$ROOT_SOURCE_HASH.narinfo" \
  "release cache has explicit source narinfo"
assert_file_exists "/tmp/static-release-origin/HEAD" \
  "uploaded static origin has HEAD"
assert_file_exists "/tmp/static-release-origin/info/refs" \
  "uploaded static origin has dumb HTTP refs"
assert_file_exists "/tmp/static-release-origin/releases/1/0/0/objects/info/packs" \
  "uploaded static origin has release pack metadata"
assert_file_exists "/tmp/static-release-origin/nix-cache-info" \
  "uploaded static origin includes cache info"
assert_file_exists "/tmp/static-release-origin/$ROOT_HASH.narinfo" \
  "uploaded static origin has root narinfo"
assert_file_exists "/tmp/static-release-origin/$LEAF_HASH.narinfo" \
  "uploaded static origin has dependency narinfo"
assert_file_exists "/tmp/static-release-origin/$ROOT_SOURCE_HASH.narinfo" \
  "uploaded static origin has source narinfo"
assert_file_contains "/tmp/static-release-origin/$ROOT_HASH.narinfo" \
  "Sig: static-release-cache:" \
  "uploaded static origin signs root narinfo"
assert_file_contains "/tmp/static-release-origin/$LEAF_HASH.narinfo" \
  "Sig: static-release-cache:" \
  "uploaded static origin signs dependency narinfo"
assert_file_contains "/tmp/static-release-origin/$ROOT_SOURCE_HASH.narinfo" \
  "Sig: static-release-cache:" \
  "uploaded static origin signs source narinfo"

"$IP" link set lo up || true
"$IP" addr add 127.0.0.1/8 dev lo 2>/dev/null || true
PYTHONUNBUFFERED=1 python3 -m http.server 18120 --bind 127.0.0.1 \
  --directory /tmp/static-release-origin > /tmp/static-release-http.log 2>&1 &
ORIGIN_PID=$!
if wait_for_static_origin; then
  pass "uploaded static origin HTTP server started"
else
  cat /tmp/static-release-http.log || true
  fail "uploaded static origin HTTP server started"
fi

echo "==> Stock Nix: copy signed release closure from uploaded origin"
delete_store_path "$ROOT_SOURCE_STORE" "closure-root-source-stock-nix"
delete_store_path "$ROOT_STORE" "closure-root-stock-nix"
delete_store_path "$LEAF_STORE" "closure-leaf-stock-nix"
nix --extra-experimental-features nix-command \
  --option require-sigs true \
  --option trusted-public-keys "$TRUSTED_PUBLIC_KEY" \
  copy --from http://127.0.0.1:18120 "$ROOT_STORE" \
  > /tmp/static-release-stock-nix-copy.out 2>&1 || {
  cat /tmp/static-release-stock-nix-copy.out
  fail "stock Nix imports signed release closure from uploaded origin"
}
cat /tmp/static-release-stock-nix-copy.out
assert_store_valid "$ROOT_STORE" "closure-root-stock-nix"
assert_store_valid "$LEAF_STORE" "closure-leaf-stock-nix"
"$ROOT_STORE/bin/closure-root" > /tmp/static-release-stock-nix-run.out
assert_file_contains /tmp/static-release-stock-nix-run.out \
  "^closure-root 1.0.0 via closure-leaf 1.0.0$" \
  "stock Nix imported release closure executes with its dependency"
