##! End-to-end Firecracker VM test covering workspace NAR seeding, snapshots,
##! restores, forks, immutable sanitized exports + noexec host views, live
##! attachments + MOVE_MOUNT_BENEATH replacement + owner-credential checks,
##! file/supplied secrets, forwarded Unix sockets, private build caches,
##! role sharing, console/audit log streaming, and daemon crash recovery.
{
  lib,
  pkgs,
  mkSystem,
  testing,
}: let
  sandboxSystem = mkSystem {
    modules = [
      ../../systems/_server-vm.nix
      {
        aos.sandbox.enable = true;
        environment.systemPackages = [pkgs.python3];
      }
    ];
    systemName = "server-sandbox-features";
  };

  sandboxBase = "${pkgs.aos-sandbox-base}";
  pythonPkg = "${pkgs.python3}";
  pythonBin = "${pkgs.python3}/bin/python3";
in
  testing.mkVMTest {
    name = "sandbox-features";
    system = sandboxSystem;
    memory = 2048;
    timeout = 420;
    kernelParams = ["earlycon=uart,io,0x3f8"];
    extraDisks = [{sizeMiB = 512;}];
    testScript =
      ''
        SANDBOX_BASE = ${builtins.toJSON sandboxBase}
        PY_PKG = ${builtins.toJSON pythonPkg}
        PY = ${builtins.toJSON pythonBin}
      ''
      + builtins.readFile ./_sandbox-features.py;
  }
