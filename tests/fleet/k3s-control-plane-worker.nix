# tests/fleet/k3s-control-plane-worker.nix — Two-machine smoke test
# for the k3s-control-plane + k3s-worker pair.
#
# Topology:
#   controlplane: pkgs.k3s-control-plane (k3s server --disable-agent)
#   worker:       pkgs.k3s-worker        (k3s agent)
#
# Both use the package-owned typed k3s module. The shared join token is
# generated after boot and resolved through an opaque system-credential
# reference; its bytes never enter the Nix store.
#
# Test cadence:
#   1. Wait for the package-owned k3s service on each machine.
#   2. Observe an admitted cluster-scoped object's exact desired revision.
#   3. From the control plane, kubectl get nodes — assert the worker
#      registered and reached the `Ready` condition. Worker
#      registration covers the round trip: token ok, TLS ok, agent
#      pulled flannel config from the API server, kubelet started.
{
  dataUrl,
  mkSystem,
  pkgs,
  lib,
  ...
}: let
  workloadImage = import ../../pkgs/kubernetes/_k3s-workload-image.nix {inherit pkgs lib;};
  controlPlaneSystem = mkSystem [
    ../../systems/server.nix
    {
      aos.packages.k3s-control-plane = {
        package = pkgs.k3s-control-plane;
        bundle = true;
      };
      aos.packages.longhorn-manager = {
        package = pkgs.longhorn-manager;
        bundle = true;
        preset = false;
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
  name = "k3s-control-plane-worker";
  # k3s server takes ~30-45s to become Ready on a 2-vCPU VM
  # (datastore init + cert gen + apiserver bootstrap). Worker
  # registration takes another ~15-30s once the server is up.
  # Budget separately for guest boot and control-plane convergence.
  timeout = 2400;
  bootTimeout = 900;
  systemReadyTimeout = 300;

  # The fleet harness in lib/testing/fleet.nix assigns
  # `192.168.50.${i + 10}` per machine via `lib.imap` over
  # `builtins.attrNames machines`. `builtins.attrNames` is
  # specified to return names in lexicographic order, so the
  # mapping is deterministic and depends only on the attribute
  # names — `controlplane` < `worker`, so controlplane→.10,
  # worker→.11.
  machines = {
    controlplane = {
      system = controlPlaneSystem;
      packages = ["k3s-control-plane" "longhorn-manager"];
    };

    worker = {
      system = workerSystem;
      packages = ["k3s-worker"];
      extraClosures = [workloadImage];
      # Containerd retains both image content and writable snapshots in /var.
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
      BASH = ${builtins.toJSON "${pkgs.bash}/bin/bash"}
      COREUTILS_PKG = ${builtins.toJSON "${pkgs.coreutils}"}
      IPROUTE2_PKG = ${builtins.toJSON "${pkgs.iproute2}"}
      JQ = ${builtins.toJSON "${pkgs.jq}/bin/jq"}
      K3S_PKG = ${builtins.toJSON "${pkgs.k3s}"}
      LONGHORN_MANAGER_VERSION = ${builtins.toJSON pkgs.longhorn-manager.version}
      NFT = ${builtins.toJSON "${pkgs.nftables}/sbin/nft"}
      WORKLOAD_IMAGE = ${builtins.toJSON "${workloadImage}"}
    ''
    + builtins.readFile ./_guest_fs_common.py
    + "\n"
    + builtins.readFile ./_k3s-fleet-helpers.py
    + "\n"
    + builtins.readFile ./_k3s-control-plane-worker.py;
}
