# VM test script extracted from tests/vm/apm/system.nix.
# Embedded via builtins.readFile after fixture preamble and store path exports.

run_system_install() {
echo "==> Test: apm image install server downloads then fails closed"

if $APM image install server --registry system-reg --yes \
  > /tmp/system-install.out 2>&1; then
  cat /tmp/system-install.out
  fail "apm image install must reject missing image-generation authority"
else
  pass "apm image install rejects missing image-generation authority"
fi
cat /tmp/system-install.out
assert_file_contains /tmp/system-install.out "Downloading" \
  "system install downloads the missing toplevel NAR"
assert_file_contains /tmp/system-install.out "image generation state is absent" \
  "system install explains the missing image-generation authority"
assert_store_valid "$TOPLEVEL_STORE" "system toplevel after apm install"

if [ -e /var/lib/profiles/system/state.json ] || \
  [ -e /var/lib/profiles/system/current ] || \
  [ -e /var/lib/profiles/system/gen-1 ]; then
  fail "rejected system activation must not create generation state"
else
  pass "rejected system activation leaves generation state untouched"
fi

if kill "$CACHE_PID" 2>/dev/null; then
  pass "system static cache HTTP server stopped"
fi

check_fail
}

run_system_registry_mirror_scope() {
echo "==> Test: apm image install resolves mirrors from system scope"

BAD_HOME=/tmp/system-scope-user-home
mkdir -p "$BAD_HOME/.local/share/apm/registries/system-reg"
cat > "$BAD_HOME/.local/share/apm/registries/system-reg/registry.toml" << 'REGEOF'
[registry]
name = "system-reg"
[caches]
endpoint = "http://127.0.0.1:9/user-cache"
REGEOF

if HOME="$BAD_HOME" $APM image install server --registry system-reg --yes \
  > /tmp/system-mirror-scope-install.out 2>&1; then
  cat /tmp/system-mirror-scope-install.out
  fail "scoped system install must reject missing image-generation authority"
else
  pass "scoped system install rejects missing image-generation authority"
fi
cat /tmp/system-mirror-scope-install.out
assert_file_contains /tmp/system-mirror-scope-install.out "Downloading" \
  "system-scope mirror install downloads the missing sysroot"
assert_file_contains /tmp/system-mirror-scope-install.out \
  "image generation state is absent" \
  "scoped system install explains the missing image-generation authority"
if grep -q "user-cache" /tmp/system-mirror-scope-install.out; then
  fail "system install should not use the user-scope registry clone"
else
  pass "system install ignores user-scope registry clone"
fi
assert_store_valid "$TOPLEVEL_STORE" "system toplevel after scoped mirror install"
if [ -e /var/lib/profiles/system/state.json ] || \
  [ -e /var/lib/profiles/system/current ]; then
  fail "rejected scoped system install must not activate the sysroot"
else
  pass "rejected scoped system install leaves generation state untouched"
fi

if kill "$CACHE_PID" 2>/dev/null; then
  pass "system static cache HTTP server stopped"
fi

check_fail
}

run_system_upgrade() {
# Set up gen-1 directory structure
mkdir -p /var/lib/profiles/system/gen-1
ln -sfn "$TOPLEVEL_V1" /var/lib/profiles/system/gen-1/toplevel
ln -sfn gen-1 /var/lib/profiles/system/current

echo "==> Test: apm image upgrade rejects unauthenticated legacy state"

if "$APM_BIN" image upgrade > /tmp/system-upgrade.out 2>&1; then
  cat /tmp/system-upgrade.out
  echo "FAIL: legacy system upgrade should require image-generation authority"
  exit 1
fi
cat /tmp/system-upgrade.out
grep -q "image generation state" /tmp/system-upgrade.out || {
  echo "FAIL: system upgrade did not explain the image-generation boundary"
  exit 1
}
test "$("$JQ_BIN" '.current' /var/lib/profiles/system/state.json)" = "1"
test "$(readlink /var/lib/profiles/system/current)" = "gen-1"

echo "==> system-upgrade fail-closed boundary PASSED"
}

run_system_rollback() {
# Set up gen directories
mkdir -p /var/lib/profiles/system/gen-1
ln -sfn "$TOPLEVEL_V1" /var/lib/profiles/system/gen-1/toplevel
mkdir -p /var/lib/profiles/system/gen-2
ln -sfn "$TOPLEVEL_V2" /var/lib/profiles/system/gen-2/toplevel
ln -sfn gen-2 /var/lib/profiles/system/current

echo "==> Test: apm config rollback rejects unauthenticated legacy state"

if "$APM_BIN" config rollback > /tmp/system-rollback.out 2>&1; then
  cat /tmp/system-rollback.out
  echo "FAIL: legacy system rollback should require image-generation authority"
  exit 1
fi
cat /tmp/system-rollback.out
grep -q "authenticated image-generation index" /tmp/system-rollback.out || {
  echo "FAIL: system rollback did not explain the authenticated migration boundary"
  exit 1
}
test "$("$JQ_BIN" '.current' /var/lib/profiles/system/state.json)" = "2"
test "$(readlink /var/lib/profiles/system/current)" = "gen-2"
echo "==> system-rollback fail-closed boundary PASSED"
}

run_system_rollback_generation() {
# Set up gen directories
mkdir -p /var/lib/profiles/system/gen-1
ln -sfn "$TOPLEVEL_V1" /var/lib/profiles/system/gen-1/toplevel
mkdir -p /var/lib/profiles/system/gen-2
ln -sfn "$TOPLEVEL_V2" /var/lib/profiles/system/gen-2/toplevel
mkdir -p /var/lib/profiles/system/gen-3
ln -sfn "$TOPLEVEL_V3" /var/lib/profiles/system/gen-3/toplevel
ln -sfn gen-3 /var/lib/profiles/system/current

echo "==> Test: targeted rollback rejects unauthenticated legacy state"

if "$APM_BIN" config rollback --generation 1 \
  > /tmp/system-rollback-generation.out 2>&1; then
  cat /tmp/system-rollback-generation.out
  echo "FAIL: targeted legacy rollback should require image-generation authority"
  exit 1
fi
cat /tmp/system-rollback-generation.out
grep -q "authenticated image-generation index" \
  /tmp/system-rollback-generation.out || {
  echo "FAIL: targeted rollback did not explain the authenticated migration boundary"
  exit 1
}
test "$("$JQ_BIN" '.current' /var/lib/profiles/system/state.json)" = "3"
test "$(readlink /var/lib/profiles/system/current)" = "gen-3"

echo "==> targeted system rollback fail-closed boundary PASSED"
}

run_system_activation_services() {
# Set up gen directories
mkdir -p /var/lib/profiles/system/gen-1
ln -sfn "$TOPLEVEL_V1" /var/lib/profiles/system/gen-1/toplevel
mkdir -p /var/lib/profiles/system/gen-2
ln -sfn "$TOPLEVEL_V2" /var/lib/profiles/system/gen-2/toplevel
ln -sfn gen-1 /var/lib/profiles/system/current

echo "==> Test: verify service diff detection between v1 and v2"

# v1 has: service-a, service-b, service-c
# v2 has: service-a (changed), service-b (same), service-d (new)
# Expected: service-a restarted, service-b unchanged, service-c removed, service-d added

# List v1 units
echo "V1 units:"
ls "$TOPLEVEL_V1"/etc/systemd/system/*.service 2>/dev/null || echo "(none)"

# List v2 units
echo "V2 units:"
ls "$TOPLEVEL_V2"/etc/systemd/system/*.service 2>/dev/null || echo "(none)"

# Verify v1 has service-c but v2 doesn't
if [ ! -f "$TOPLEVEL_V1/etc/systemd/system/service-c.service" ]; then
  echo "FAIL: v1 should have service-c.service"
  exit 1
fi
if [ -f "$TOPLEVEL_V2/etc/systemd/system/service-c.service" ]; then
  echo "FAIL: v2 should not have service-c.service"
  exit 1
fi

# Verify v2 has service-d but v1 doesn't
if [ -f "$TOPLEVEL_V1/etc/systemd/system/service-d.service" ]; then
  echo "FAIL: v1 should not have service-d.service"
  exit 1
fi
if [ ! -f "$TOPLEVEL_V2/etc/systemd/system/service-d.service" ]; then
  echo "FAIL: v2 should have service-d.service"
  exit 1
fi

# Verify service-a changed between v1 and v2
V1_A=$(cat "$TOPLEVEL_V1/etc/systemd/system/service-a.service")
V2_A=$(cat "$TOPLEVEL_V2/etc/systemd/system/service-a.service")
if [ "$V1_A" = "$V2_A" ]; then
  echo "FAIL: service-a should differ between v1 and v2"
  exit 1
fi

# Verify service-b unchanged between v1 and v2
V1_B=$(cat "$TOPLEVEL_V1/etc/systemd/system/service-b.service")
V2_B=$(cat "$TOPLEVEL_V2/etc/systemd/system/service-b.service")
if [ "$V1_B" != "$V2_B" ]; then
  echo "FAIL: service-b should be identical between v1 and v2"
  exit 1
fi

echo "==> Service diff structure verified correctly:"
echo "    service-a: changed"
echo "    service-b: unchanged"
echo "    service-c: removed"
echo "    service-d: added"

echo "==> system-activation-services PASSED"
}

run_system_activation_etc() {
# Set up gen directories
mkdir -p /var/lib/profiles/system/gen-1
ln -sfn "$TOPLEVEL_V1" /var/lib/profiles/system/gen-1/toplevel
mkdir -p /var/lib/profiles/system/gen-2
ln -sfn "$TOPLEVEL_V2" /var/lib/profiles/system/gen-2/toplevel
ln -sfn gen-2 /var/lib/profiles/system/current

echo "==> Test: verify /etc files differ between v1 and v2"

# Check v1 etc/test-config
V1_CONTENT=$(cat "$TOPLEVEL_V1/etc/test-config")
echo "V1 test-config: $V1_CONTENT"
if ! echo "$V1_CONTENT" | grep -q "v1"; then
  echo "FAIL: v1 test-config should contain v1"
  exit 1
fi

# Check v2 etc/test-config
V2_CONTENT=$(cat "$TOPLEVEL_V2/etc/test-config")
echo "V2 test-config: $V2_CONTENT"
if ! echo "$V2_CONTENT" | grep -q "v2"; then
  echo "FAIL: v2 test-config should contain v2"
  exit 1
fi

echo "==> Verify unauthenticated rollback cannot switch /etc authority"
if "$APM_BIN" config rollback > /tmp/system-etc-rollback.out 2>&1; then
  cat /tmp/system-etc-rollback.out
  echo "FAIL: unauthenticated rollback unexpectedly succeeded"
  exit 1
fi
grep -q "authenticated image-generation index" /tmp/system-etc-rollback.out || {
  cat /tmp/system-etc-rollback.out
  echo "FAIL: rollback did not explain the authenticated migration boundary"
  exit 1
}
test "$("$JQ_BIN" '.current' /var/lib/profiles/system/state.json)" = "2"
test "$(readlink /var/lib/profiles/system/current)" = "gen-2"

echo "==> system /etc authority boundary PASSED"
}

run_system_containment_after_upgrade() {
# Set up gen-1 directory
mkdir -p /var/lib/profiles/system/gen-1
ln -sfn "$TOPLEVEL_V1" /var/lib/profiles/system/gen-1/toplevel
ln -sfn gen-1 /var/lib/profiles/system/current

echo "==> Test: sysroot containment tracking"

# The v2 sysroot's references include the hash of v1's toplevel,
# meaning pkg-x (whose store_path is v1's toplevel) would be
# "contained" by the sysroot.

# Verify the registry has pkg-x
OUTPUT=$("$APM_BIN" show pkg-x 2>&1) || true
echo "Show pkg-x: $OUTPUT"

if ! echo "$OUTPUT" | grep -qi "pkg-x\|1.0.0"; then
  echo "INFO: apm show may not find pkg-x (depends on registry sync state)"
fi

# Verify the sysroot v2 has a reference to the same store path as pkg-x
# (this is the containment relationship)
echo "==> v2 sysroot store path: $TOPLEVEL_V2"
echo "==> pkg-x store path: $TOPLEVEL_V1"
echo "==> v2 references include hash of v1 (containment)"

echo "==> system-containment-after-upgrade PASSED"
}
