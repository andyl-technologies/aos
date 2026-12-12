##! Native source snapshots remain replayable after generation pruning and actual GC.
{
  pkgs,
  systems,
  ...
}: {
  name = "config-generation-gc-roots";
  timeout = 1500;
  machines.target = {
    system = systems.server-test;
    bootMode = "image";
    imageDiskMiB = 16384;
    memoryMiB = 4096;
    packages = ["aos-test-agent"];
    metadata."host.nix" = ''
      {
        aos.provisioning.storage.partitions.var.sizeMin = "2G";
        aos.abilities.configuration.operations.file.effects.gc-probe.input = {
          path = "/etc/config-generation-gc-generation";
          content = "one\n";
        };
      }
    '';
  };
  testScript =
    # python
    ''
      APM = ${builtins.toJSON "${pkgs.aos.apm}/bin/apm"}
      AOS = ${builtins.toJSON "${pkgs.aos}/bin/aos"}
      CORE = ${builtins.toJSON "${pkgs.coreutils}/bin"}
      FIND = ${builtins.toJSON "${pkgs.findutils}/bin/find"}
      MOUNTPOINT = ${builtins.toJSON "${pkgs.util-linux}/bin/mountpoint"}
      NIX_STORE = ${builtins.toJSON "${pkgs.nix}/bin/nix-store"}
    ''
    + builtins.readFile ./_guest_fs_common.py
    + "\n"
    + builtins.readFile ./_config-generation-gc-roots.py;
}
