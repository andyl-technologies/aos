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
      script =
        ''
          cryptsetup=${lib.escapeShellArg "${pkgs.cryptsetup}"}
          device_mapper=${lib.escapeShellArg "${pkgs.device-mapper}"}
          systemd=${lib.escapeShellArg "${pkgs.systemd}"}
        ''
        + builtins.readFile ./_systemd-verity-check.sh;
    }
  ];

  meta.description = "Static check for systemd RootImage dm-verity support";
}
