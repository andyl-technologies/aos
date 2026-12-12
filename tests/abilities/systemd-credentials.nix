# tests/abilities/systemd-credentials.nix — systemd credential substrate check.
#
# Verifies the static systemd pieces that TPM2-sealed service credentials
# depend on.
{
  pkgs,
  lib,
}:
pkgs.mkDerivation {
  pname = "systemd-credentials-check";
  version = "0";
  src = null;

  buildDeps = [pkgs.grep];

  phases = [
    {
      name = "check";
      script =
        ''
          systemd=${lib.escapeShellArg "${pkgs.systemd}"}
        ''
        + builtins.readFile ./_systemd-credentials.sh;
    }
  ];

  meta.description = "Static check for systemd credentials, credstore, and TPM2 support";
}
