##! Typed named-credential resolution and delivery lifecycle acceptance.
{
  pkgs,
  systems,
  ...
}: let
  secretSystem = systems.server-test.extendModules {
    modules = [
      {
        aos.packages.aos-credential-delivery-test = {
          package = pkgs.aos-credential-delivery-test;
          bundle = true;
        };
        "aos-credential-delivery-test".enable = false;
      }
    ];
  };
in {
  name = "credential-delivery";
  timeout = 1200;

  machines.target = {
    system = secretSystem;
    bootMode = "image";
    imageDiskMiB = 16384;
    memoryMiB = 4096;
    packages = ["aos-test-agent" "aos-credential-delivery-test"];
    metadata."host.nix" = ''
      {
        aos.provisioning.storage.partitions.var.sizeMin = "2G";
      }
    '';
  };

  testScript =
    # python
    ''
      AOS = ${builtins.toJSON "${pkgs.aos}/bin/aos"}
      APM = ${builtins.toJSON "${pkgs.aos.apm}/bin/apm"}
      FIND = ${builtins.toJSON "${pkgs.findutils}/bin/find"}
    ''
    + builtins.readFile ./_guest_fs_common.py
    + "\n"
    + builtins.readFile ./_credential-delivery.py;
}
