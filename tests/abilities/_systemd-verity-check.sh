# Static systemd dm-verity substrate check extracted from tests/abilities/systemd-verity.nix.
# Embedded via builtins.readFile after cryptsetup, device_mapper, and systemd
# store paths are assigned.

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

test -x "$cryptsetup/sbin/veritysetup" \
  || fail "veritysetup is missing from cryptsetup"
test -f "$device_mapper/lib/udev/rules.d/10-dm.rules" \
  || fail "device-mapper's primary udev rule is missing"
test -f "$device_mapper/lib/udev/rules.d/13-dm-disk.rules" \
  || fail "device-mapper's persistent disk udev rule is missing"
test -f "$device_mapper/lib/udev/rules.d/99-z-aos-dm-ready.rules" \
  || fail "device-mapper's unsuspended readiness rule is missing"
test -x "$systemd/lib/systemd/systemd-veritysetup" \
  || fail "systemd-veritysetup is missing"
test -x "$systemd/lib/systemd/system-generators/systemd-veritysetup-generator" \
  || fail "systemd-veritysetup-generator is missing"
test -f "$systemd/lib/systemd/system/veritysetup.target" \
  || fail "veritysetup.target is missing"
test -f "$systemd/lib/systemd/system/remote-veritysetup.target" \
  || fail "remote-veritysetup.target is missing"

"$cryptsetup/sbin/veritysetup" --version >/dev/null \
  || fail "veritysetup failed to execute"
"$systemd/lib/systemd/systemd-veritysetup" --version >/dev/null \
  || fail "systemd-veritysetup failed to execute"

mkdir -p "$out"
{
  echo "cryptsetup=$cryptsetup"
  echo "veritysetup=$cryptsetup/sbin/veritysetup"
  echo "systemd=$systemd"
  echo "systemd-veritysetup=$systemd/lib/systemd/systemd-veritysetup"
  echo "systemd-veritysetup-generator=$systemd/lib/systemd/system-generators/systemd-veritysetup-generator"
} > "$out/result"
