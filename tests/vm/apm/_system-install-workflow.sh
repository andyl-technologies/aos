# Real system install workflow setup for APM system VM tests.
# Concatenated into testScript after fixtures.setupPreamble and variable
# bindings for NIX_LIB_PATH, UTIL_LINUX_PKG, IPROUTE2_PKG, and TOPLEVEL_STORE.

export NIX_REMOTE=""
export NIX_CONF_DIR=/tmp/nix-conf
export LD_LIBRARY_PATH="${NIX_LIB_PATH}${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
mkdir -p "$NIX_CONF_DIR" /nix/var/nix/db /nix/var/nix/gcroots
cat > "$NIX_CONF_DIR/nix.conf" << 'NIXCONF'
experimental-features = nix-command
sandbox = false
NIXCONF
nix-store --init || true
nix-store --load-db < /usr/lib/aos/nix-registration
mkdir -p /var/lib/profiles /nix/var/nix/gcroots/aos-profiles
if ! "${UTIL_LINUX_PKG}/bin/mountpoint" -q /nix/var/nix/gcroots/aos-profiles; then
  "${UTIL_LINUX_PKG}/bin/mount" --bind \
    /var/lib/profiles /nix/var/nix/gcroots/aos-profiles
fi

mount -o remount,rw / || true

TOPLEVEL_HASH=$(basename "$TOPLEVEL_STORE" | cut -d- -f1)

assert_store_valid() {
  path="$1"
  label="$2"
  if nix-store --check-validity "$path" > "/tmp/system-valid-$label.out" 2>&1; then
    pass "$label valid in store"
  else
    cat "/tmp/system-valid-$label.out"
    fail "$label should be valid in store"
  fi
}

assert_store_missing() {
  path="$1"
  label="$2"
  if nix-store --check-validity "$path" > "/tmp/system-missing-$label.out" 2>&1; then
    cat "/tmp/system-missing-$label.out"
    fail "$label should be missing from store"
  else
    pass "$label missing from store"
  fi
}

wait_for_system_cache() {
  for _i in 1 2 3 4 5 6 7 8 9 10; do
    if curl -sf http://127.0.0.1:18085/nix-cache-info >/dev/null; then
      return 0
    fi
    sleep 1
  done
  return 1
}

echo "==> Maintainer: publish server sysroot and static cache"
create_publish_registry system-reg
REG_DIR="$REG_STORAGE/system-reg"
DEFAULT_BRANCH=$(git -C "$REG_DIR" symbolic-ref --short HEAD)

publish_vm_package "$TOPLEVEL_STORE" \
  --name server \
  --version 2026.03 \
  --description "System install workflow sysroot" \
  --license MIT \
  --maintainer system-workflow@example.invalid \
  --sysroot \
  --registry system-reg \
  --no-commit > /tmp/system-publish.out 2>&1 || {
  cat /tmp/system-publish.out
  fail "apr publish creates system sysroot package"
}
cat /tmp/system-publish.out

assert_file_contains "$REG_DIR/packages/s/server.toml" \
  "sysroot = true" "published server is marked sysroot"
assert_file_contains "$REG_DIR/packages/s/server.toml" \
  "$TOPLEVEL_HASH" "published server metadata records store hash"
assert_file_exists "$REG_DIR/store/$(printf %.2s "$TOPLEVEL_HASH")/$TOPLEVEL_HASH" \
  "published server store record exists"

$APR verify --registry system-reg > /tmp/system-verify.out 2>&1 || {
  cat /tmp/system-verify.out
  fail "apr verify accepts system install registry"
}
cat /tmp/system-verify.out
assert_file_contains /tmp/system-verify.out "no errors" \
  "apr verify validates system sysroot metadata"

$APR cache generate \
  --registry system-reg \
  --output /tmp/system-cache \
  --cache-url http://127.0.0.1:18085 \
  --priority 43 \
  --no-commit > /tmp/system-cache-generate.out 2>&1 || {
  cat /tmp/system-cache-generate.out
  fail "apr cache generate creates system static cache"
}
cat /tmp/system-cache-generate.out
assert_file_exists "/tmp/system-cache/$TOPLEVEL_HASH.narinfo" \
  "static cache has system toplevel narinfo"
assert_file_contains "$REG_DIR/registry.toml" \
  "http://127.0.0.1:18085" "registry records system cache URL"

git -C "$REG_DIR" add -A
git -C "$REG_DIR" commit -m "release: server 2026.03 sysroot"
git init --bare --object-format=sha256 /tmp/system-origin.git
git -C "$REG_DIR" remote add origin /tmp/system-origin.git
git -C "$REG_DIR" push origin "$DEFAULT_BRANCH"

"${IPROUTE2_PKG}/sbin/ip" link set lo up || true
"${IPROUTE2_PKG}/sbin/ip" addr add 127.0.0.1/8 dev lo 2>/dev/null || true
PYTHONUNBUFFERED=1 python3 -m http.server 18085 --bind 127.0.0.1 \
  --directory /tmp/system-cache > /tmp/system-cache-http.log 2>&1 &
CACHE_PID=$!
if wait_for_system_cache; then
  pass "system static cache HTTP server started"
else
  cat /tmp/system-cache-http.log || true
  fail "system static cache HTTP server started"
fi

echo "==> Consumer: sync system registry"
mkdir -p /etc/apm/registries.d /var/lib/apm/registries /var/lib/apm/remote \
  /var/lib/apm/cache /var/lib/profiles/system
cat > /etc/apm/registries.d/system-reg.toml << CFGEOF
[registry]
name = "system-reg"
url = "file:///tmp/system-origin.git"
priority = 500
enabled = true
branch = "$DEFAULT_BRANCH"

[registry.signing]
required = false
CFGEOF
git clone --branch "$DEFAULT_BRANCH" /tmp/system-origin.git /var/lib/apm/registries/system-reg
ln -sfn /var/lib/apm/registries/system-reg /var/lib/apm/remote/system-reg

assert_store_valid "$TOPLEVEL_STORE" "system toplevel before deletion"
nix-store --delete --ignore-liveness "$TOPLEVEL_STORE" > /tmp/system-delete.out 2>&1 || {
  cat /tmp/system-delete.out
  fail "system toplevel should be deletable before install"
}
assert_store_missing "$TOPLEVEL_STORE" "system toplevel before apm install"
