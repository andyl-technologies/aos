# tests/fleet/k3s-combined-worker.nix — Two-machine smoke test for
# the k3s-combined + k3s-worker pair.
#
# Topology:
#   combined: pkgs.k3s-combined (k3s server, no --disable-agent)
#   worker:   pkgs.k3s-worker   (k3s agent)
#
# Combined plays both control-plane and worker; worker joins
# pointing at combined's harness-assigned IP. Functionally a
# 2-node cluster where one node also runs the API server.
{
  dataUrl,
  mkSystem,
  pkgs,
  lib,
  ...
}: let
  workloadImage = import ../../pkgs/kubernetes/_k3s-workload-image.nix {inherit pkgs lib;};
  combinedSystem = mkSystem [
    ../../systems/server.nix
    {
      aos.packages.k3s-combined = {
        package = pkgs.k3s-combined;
        bundle = true;
      };
    }
  ];

  workerSystem = mkSystem [
    ../../systems/server.nix
    {
      aos.packages.k3s-worker = {
        package = pkgs.k3s-worker;
        bundle = true;
      };
    }
  ];
in {
  name = "k3s-combined-worker";
  timeout = 2400;
  bootTimeout = 900;
  systemReadyTimeout = 300;

  # The fleet harness in lib/testing/fleet.nix assigns
  # `192.168.50.${i + 10}` per machine via `lib.imap` over
  # `builtins.attrNames machines`. `builtins.attrNames` is
  # specified to return names in lexicographic order, so the
  # mapping is deterministic and depends only on the attribute
  # names — `combined` < `worker`, so combined→.10, worker→.11.
  machines = {
    combined = {
      system = combinedSystem;
      packages = ["k3s-combined"];
      extraClosures = [workloadImage];
      # Containerd retains both image content and writable snapshots in /var.
      varSizeMiB = 4096;
    };

    worker = {
      system = workerSystem;
      packages = ["k3s-worker"];
      extraClosures = [workloadImage];
      varSizeMiB = 4096;
    };
  };

  testScript =
    builtins.readFile ../../qualification/providers/k3s/k3s-lifecycle.py
    + "\n"
    +
    # python
    ''
      APM = ${builtins.toJSON "${pkgs.aos.apm}/bin/apm"}
      COREUTILS_PKG = ${builtins.toJSON "${pkgs.coreutils}"}
      IPROUTE2_PKG = ${builtins.toJSON "${pkgs.iproute2}"}
      K3S_PKG = ${builtins.toJSON "${pkgs.k3s}"}
      WORKLOAD_IMAGE = ${builtins.toJSON "${workloadImage}"}
    ''
    + builtins.readFile ./_guest_fs_common.py
    + "\n"
    + builtins.readFile ./_k3s-fleet-helpers.py
    + "\n"
    + builtins.readFile ./_k3s-combined-worker.py;
}
