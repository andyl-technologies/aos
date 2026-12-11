##! End-to-end Firecracker VM test for AOS local sandbox MVP lifecycle,
##! execution, confinement, XFS project quotas, and fail-closed audit logging.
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
    systemName = "server-sandbox-lifecycle";
  };

  sandboxBase = "${pkgs.aos-sandbox-base}";
in
  testing.mkVMTest {
    name = "sandbox-lifecycle";
    system = sandboxSystem;
    memory = 2048;
    timeout = 300;
    kernelParams = ["earlycon=uart,io,0x3f8"];
    extraDisks = [{sizeMiB = 512;}];
    testScript =
      ''
        SANDBOX_BASE = ${builtins.toJSON sandboxBase}
      ''
      + builtins.readFile ./_sandbox-lifecycle.py;
  }
