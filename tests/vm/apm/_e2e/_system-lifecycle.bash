# End-to-end APR/APM sysroot download and fail-closed image authority VM test.
# Embedded by tests/vm/apm/e2e.nix after _e2e/_common.bash.

run_e2e_system_lifecycle() {
echo "==> Test: APR/APM sysroot downloads fail closed without image authority"

SYSTEM_V1_STORE="$SYSTEM_V1"
SYSTEM_V2_STORE="$SYSTEM_V2"
SYSTEM_V1_HASH=$(basename "$SYSTEM_V1_STORE" | cut -d- -f1)
SYSTEM_V2_HASH=$(basename "$SYSTEM_V2_STORE" | cut -d- -f1)

publish_system_version() {
  version="$1"
  store_path="$2"
  run_logged "/tmp/e2e-system-publish-$version.out" publish_vm_package "$store_path" \
    --name server \
    --version "$version" \
    --description "End-to-end system sysroot" \
    --license MIT \
    --maintainer e2e-system@example.invalid \
    --sysroot \
    --registry e2e-system-reg \
    --no-commit || {
    fail "apr publish system $version"
  }

  run_logged "/tmp/e2e-system-verify-$version.out" "$APR" verify --registry e2e-system-reg || {
    fail "apr verify accepts system $version"
  }

  run_logged "/tmp/e2e-system-cache-$version.out" "$APR" cache generate \
    --registry e2e-system-reg \
    --output /tmp/e2e-system-cache \
    --cache-url http://127.0.0.1:18121 \
    --priority 46 \
    --no-commit || {
    fail "apr cache generate system $version"
  }

  commit_fixture_changes "$REG_DIR" "release: server $version"
}

create_publish_registry e2e-system-reg
REG_DIR="$REG_STORAGE/e2e-system-reg"
DEFAULT_BRANCH=$(git -C "$REG_DIR" symbolic-ref --short HEAD)
git init --bare --object-format=sha256 /tmp/e2e-system-origin.git
git -C /tmp/e2e-system-origin.git symbolic-ref HEAD "refs/heads/$DEFAULT_BRANCH"
git -C "$REG_DIR" remote add origin /tmp/e2e-system-origin.git
git -C "$REG_DIR" push origin "$DEFAULT_BRANCH"

publish_system_version 2026.03 "$SYSTEM_V1_STORE"
assert_file_exists "/tmp/e2e-system-cache/$SYSTEM_V1_HASH.narinfo" \
  "static cache has system v1 narinfo"
git -C "$REG_DIR" push origin "$DEFAULT_BRANCH"

$IP link set lo up || true
$IP addr add 127.0.0.1/8 dev lo 2>/dev/null || true
start_static_cache 18121 /tmp/e2e-system-cache /tmp/e2e-system-cache-http.log

mkdir -p /etc/apm/registries.d /var/lib/apm/registries /var/lib/apm/remote \
  /var/lib/apm/cache /var/lib/profiles/system
cat > /etc/apm/registries.d/e2e-system-reg.toml << CFGEOF
[registry]
name = "e2e-system-reg"
url = "file:///tmp/e2e-system-origin.git"
priority = 500
enabled = true
branch = "$DEFAULT_BRANCH"
CFGEOF
run_logged /tmp/e2e-system-clone.out git clone --branch "$DEFAULT_BRANCH" \
  /tmp/e2e-system-origin.git /var/lib/apm/registries/e2e-system-reg || {
  fail "system registry clone succeeds"
}
ln -sfn /var/lib/apm/registries/e2e-system-reg \
  /var/lib/apm/remote/e2e-system-reg

mount -o remount,rw / || true
delete_store_path "$SYSTEM_V1_STORE" "system-v1"
if run_logged /tmp/e2e-system-install.out "$APM" image install server \
  --registry e2e-system-reg --yes; then
  fail "apm image install must reject a host without image-generation authority"
else
  pass "apm image install rejects a host without image-generation authority"
fi
assert_file_contains /tmp/e2e-system-install.out "Downloading" \
  "apm image install downloads v1 sysroot"
assert_file_contains /tmp/e2e-system-install.out "image generation state is absent" \
  "apm image install explains the missing image-generation authority"
assert_store_valid "$SYSTEM_V1_STORE" "system-v1"
"$SYSTEM_V1_STORE/bin/e2e-system-version" > /tmp/e2e-system-run-v1.out
assert_file_contains /tmp/e2e-system-run-v1.out "e2e system 2026.03" \
  "downloaded system v1 closure runs directly"
if [ -e /var/lib/profiles/system/current ] || \
  [ -e /var/lib/profiles/system/state.json ]; then
  fail "rejected v1 activation must not create a system generation"
else
  pass "rejected v1 activation leaves system generation state untouched"
fi

export HOME=/tmp
APM_CONFIG="$HOME/.config/apm"
publish_system_version 2026.04 "$SYSTEM_V2_STORE"
assert_file_exists "/tmp/e2e-system-cache/$SYSTEM_V2_HASH.narinfo" \
  "static cache has system v2 narinfo"
git -C "$REG_DIR" push origin "$DEFAULT_BRANCH"

run_logged /tmp/e2e-system-pull-v2.out git -C /var/lib/apm/registries/e2e-system-reg pull --ff-only || {
  fail "system registry clone fast-forwards to v2"
}

delete_store_path "$SYSTEM_V2_STORE" "system-v2"
if run_logged /tmp/e2e-system-install-v2.out "$APM" image install server \
  --registry e2e-system-reg --yes; then
  fail "apm image install must reject v2 without image-generation authority"
else
  pass "apm image install rejects v2 without image-generation authority"
fi
assert_file_contains /tmp/e2e-system-install-v2.out "Downloading" \
  "apm image install downloads v2 sysroot before activation"
assert_file_contains /tmp/e2e-system-install-v2.out "image generation state is absent" \
  "v2 activation reports the same image-generation authority boundary"
assert_store_valid "$SYSTEM_V2_STORE" "system-v2"
"$SYSTEM_V2_STORE/bin/e2e-system-version" > /tmp/e2e-system-run-v2.out
assert_file_contains /tmp/e2e-system-run-v2.out "e2e system 2026.04" \
  "downloaded system v2 closure runs directly"

if run_logged /tmp/e2e-system-upgrade.out "$APM" image upgrade; then
  fail "apm image upgrade must reject a host with no image generation"
else
  pass "apm image upgrade rejects a host with no image generation"
fi
if run_logged /tmp/e2e-system-rollback.out "$APM" config rollback; then
  fail "apm config rollback must reject a host with no image generation"
else
  pass "apm config rollback rejects a host with no image generation"
fi
if [ -e /var/lib/profiles/system/current ] || \
  [ -e /var/lib/profiles/system/state.json ]; then
  fail "rejected legacy lifecycle commands must not create system state"
else
  pass "rejected legacy lifecycle commands leave system state untouched"
fi

stop_static_cache
check_fail
}
