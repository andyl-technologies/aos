# tests/abilities/systemd-verity.nix — systemd dm-verity substrate check.
#
# Verifies the static userspace pieces that dm-verity roots, including
# RootImage= with a signed root hash, depend on.
{
  pkgs,
  lib,
}:
pkgs.mkDerivation {
  pname = "systemd-verity-check";
  version = "0";
  src = null;

  phases = [
    {
      name = "check";
      script = ''
        cryptsetup=${pkgs.cryptsetup}
        device_mapper=${pkgs.device-mapper}
        systemd=${pkgs.systemd}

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
      '';
    }
  ];

  meta.description = "Static check for systemd RootImage dm-verity support";
}
