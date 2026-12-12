##! Checks Linux process emulation and the binfmt_misc preserved-argv contract.
{
  pkgs,
  qemu,
}: let
  cpu = pkgs.stdenv.hostPlatform.constraints.cpu;
  architecture =
    if cpu == "i686"
    then "i386"
    else cpu;
in
  pkgs.mkDerivation {
    pname = "aos-qemu-linux-user";
    version = "1";
    src = null;
    buildDeps = [qemu];
    runtimeDeps = [pkgs.gcc-libs];
    phases = [
      {
        name = "check";
        script =
          ''
            QEMU_USER=${pkgs.lib.escapeShellArg "${qemu}/bin/qemu-${architecture}"}
            QEMU_BINFMT=${pkgs.lib.escapeShellArg "${qemu}/bin/qemu-${architecture}-binfmt-P"}
          ''
          + builtins.readFile ./_qemu-linux-user.sh;
      }
    ];
  }
