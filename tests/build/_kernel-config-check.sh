# Resolved kernel config assertions extracted from tests/build/kernel-config.nix.
# Embedded via builtins.readFile after cfg and system are assigned and the
# generated check-line placeholders are substituted.

set -eu
[ -f "$cfg" ] || {
  echo "FAIL: kernel config $cfg not found"
  exit 1
}

fail() {
  echo "FAIL: $1"
  exit 1
}

# Required to be enabled.
assert_enabled() {
  grep -q "^CONFIG_$1=y" "$cfg" || fail "CONFIG_$1 is not enabled"
  echo "ok: CONFIG_$1=y"
}

# Required to hold a specific value.
assert_value() {
  grep -q "^CONFIG_$1=$2$" "$cfg" || fail "CONFIG_$1 is not $2"
  echo "ok: CONFIG_$1=$2"
}

# Must not be enabled (unset or explicitly "is not set" are fine).
assert_disabled() {
  if grep -q "^CONFIG_$1=y" "$cfg"; then
    fail "CONFIG_$1 must not be enabled"
  fi
  echo "ok: CONFIG_$1 disabled"
}

echo "==> Kernel config checks ($system)"
@ENABLED_CHECKS@
@VALUE_CHECKS@
@DISABLED_CHECKS@

[ -f "$module_root/kernel/drivers/net/ethernet/google/gve/gve.ko" ] || fail "missing gve.ko module in $module_root"
echo "ok: gve.ko present"

echo "==> All kernel config checks passed."
mkdir -p "$out"
echo "PASS" > "$out/result"
