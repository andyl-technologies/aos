##! End-to-end Firecracker VM test for AOS local sandbox networking, nftables
##! default-deny firewall, DNS stub, conntrack revocation, published ports,
##! and on-demand `forward` (`dial`).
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
        aos.sandbox = {
          enable = true;
          internet = true;
          destinations = ["192.0.2.0/24"];
          dnsUseHostResolv = false;
          dnsmasqExtraArgs = [
            "--address=/sandbox.test/192.0.2.10"
          ];
        };
        environment.systemPackages = [pkgs.python3];
      }
    ];
    systemName = "server-sandbox-network";
  };

  sandboxBase = "${pkgs.aos-sandbox-base}";
  pythonPkg = "${pkgs.python3}";
  pythonBin = "${pkgs.python3}/bin/python3";
in
  testing.mkVMTest {
    name = "sandbox-network";
    system = sandboxSystem;
    memory = 2048;
    timeout = 360;
    kernelParams = ["earlycon=uart,io,0x3f8"];
    extraDisks = [{sizeMiB = 512;}];
    testScript =
      ''
        SANDBOX_BASE = ${builtins.toJSON sandboxBase}
        PY_PKG = ${builtins.toJSON pythonPkg}
        PY = ${builtins.toJSON pythonBin}
      ''
      + builtins.readFile ./_sandbox-network.py;
  }
