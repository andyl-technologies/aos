##! tests/fleet/container-runtime.nix -- Production AOS OCI runtime contract.
##!
##! Loads the production scratch image into AOS-built containerd/runc through
##! AOS-built nerdctl. The guest then proves the image's exec-only PID 1,
##! daemonless Nix database, baked-root liveness, read-only admission boundary,
##! and persistent user-scope APM lifecycle.
{
  lib,
  mkSystem,
  pkgs,
  systems,
}: let
  aosSystem = pkgs.stdenv.hostPlatform.system;
  containerImage = systems.server.build.defaultContainer;
  dockerArchive = containerImage.platforms.${aosSystem}.dockerArchive;

  fixtures = import ../vm/apm/fixtures.nix {
    inherit pkgs;
    aosPkg = pkgs.aos;
  };
  fixtureTool = import ./_container-runtime-tool.nix {inherit pkgs;};
  publication = import ./_container-publication-project.nix {
    inherit lib pkgs;
    packages.container-runtime-tool = fixtureTool;
  };

  containerdPath = lib.concatStringsSep ":" [
    "${pkgs.containerd}/bin"
    "${pkgs.runc}/sbin"
    "${pkgs.coreutils}/bin"
    "${pkgs.kmod}/bin"
    "${pkgs.kmod}/sbin"
  ];

  # Overlay snapshots retain shared image layers instead of copying the entire
  # parent filesystem during every layer import and workload launch.
  snapshotter = "overlayfs";
  containerPlatform =
    if pkgs.stdenv.hostPlatform.isAarch64
    then "linux/arm64"
    else "linux/amd64";
  containerdConfig = pkgs.writeTextFile {
    name = "aos-container-runtime-test.toml";
    destination = "/config.toml";
    text = ''
      version = 3
      [[plugins."io.containerd.transfer.v1.local".unpack_config]]
        platform = "${containerPlatform}"
        snapshotter = "${snapshotter}"
    '';
  };

  runtimeSystem = mkSystem [
    ../../systems/server-test.nix
    {
      # Keep the daemon test-local. The production container image remains a
      # scratch image and contains none of the host runtime implementation.
      systemd.services.aos-container-runtime-test = {
        description = "AOS container runtime fleet-test daemon";
        wantedBy = ["multi-user.target"];
        after = ["local-fs.target"];
        serviceConfig = {
          Type = "notify";
          ExecStart =
            "${pkgs.containerd}/bin/containerd"
            + " --config ${containerdConfig}/config.toml"
            + " --address /run/aos-containerd/containerd.sock"
            + " --root /var/lib/aos-containerd"
            + " --state /run/aos-containerd";
          Environment = ["PATH=${containerdPath}"];
          Delegate = true;
          KillMode = "process";
          Restart = "on-failure";
          RestartSec = "1s";
          StateDirectory = "aos-containerd";
          RuntimeDirectory = "aos-containerd";
        };
      };
    }
  ];

  address = "/run/aos-containerd/containerd.sock";
  nerdctl =
    "${pkgs.nerdctl}/bin/nerdctl"
    + " --address ${address}"
    + " --namespace aos-container-test"
    + " --snapshotter ${snapshotter}";
  bash = "${pkgs.bash}/bin/bash";
  nixStore = "${pkgs.nix}/bin/nix-store";
  profileBin = "/var/lib/profiles/per-user/root/current/bin/container-runtime-tool";
in {
  name = "container-runtime";
  timeout = 1200;
  # Host configuration evaluation precedes agent startup and has taken 185s
  # while the native package builds run concurrently.
  bootTimeout = 300;

  machines.runtime = {
    system = runtimeSystem;
    # The archive deliberately retains no Nix references, so the harness must
    # carry it explicitly. The fixture tool is present only on the outer VM;
    # APR publishes it into a test-local cache for the container to download.
    # The VM harness already carries coreutils as an explicit root, and its
    # reference-graph contract rejects duplicate roots. Retain every other
    # dependency declared by the shared APM fixture.
    extraClosures =
      (lib.remove pkgs.coreutils fixtures.commonDeps)
      ++ [
        dockerArchive
        fixtureTool
        publication.project
        pkgs.aos.apr
        pkgs.curl
        pkgs.nerdctl
        pkgs.python3
      ];
    memoryMiB = 3072;
    varSizeMiB = 6144;
  };

  testScript =
    # python
    ''
      APR_PKG = ${builtins.toJSON "${pkgs.aos.apr}"}
      BASH = ${builtins.toJSON bash}
      CONTAINERD_PKG = ${builtins.toJSON "${pkgs.containerd}"}
      COREUTILS_PKG = ${builtins.toJSON "${pkgs.coreutils}"}
      CURL_PKG = ${builtins.toJSON "${pkgs.curl}"}
      DOCKER_ARCHIVE = ${builtins.toJSON "${dockerArchive}"}
      FINDUTILS_PKG = ${builtins.toJSON "${pkgs.findutils}"}
      FIXTURE_TOOL = ${builtins.toJSON "${fixtureTool}"}
      FIXTURES_SETUP_PREAMBLE = ${builtins.toJSON fixtures.setupPreamble}
      GREP_PKG = ${builtins.toJSON "${pkgs.grep}"}
      NERDCTL = ${builtins.toJSON nerdctl}
      NERDCTL_PKG = ${builtins.toJSON "${pkgs.nerdctl}"}
      NIX_STORE = ${builtins.toJSON nixStore}
      PROFILE_BIN = ${builtins.toJSON profileBin}
      PUBLICATION_PROJECT = ${builtins.toJSON "${publication.project}"}
      PYTHON3_PKG = ${builtins.toJSON "${pkgs.python3}"}
      RUNC_PKG = ${builtins.toJSON "${pkgs.runc}"}
    ''
    + builtins.readFile ./_container-runtime.py;
}
