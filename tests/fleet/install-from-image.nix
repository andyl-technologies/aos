# tests/fleet/install-from-image.nix - The installation guide, as a test.
#
# The AOS install flow, end to end, using only
# what a new user has — the published raw image and apm:
#
#   1. INSTALL  — boot the stock raw image under OVMF (UEFI → sd-boot →
#                 UKI → systemd initrd). There is no metadata input;
#                 systemd-repart carves swap and var (taking the
#                 rest) in the trailing free space of the grown per-run disk.
#                 root-a (the read-only erofs base) ships in the image
#                 sized-to-fit and is never resized.
#   2. BOOT     — first boot reaches multi-user.target; the layout is
#                 asserted: the root is mounted read-only erofs (immutable,
#                 not grown) and /var filled the disk. This is the first CI
#                 exercise of the sd-boot/UKI path and the systemd-repart
#                 substrate carving a real disk.
#   3. UPDATE   — `apm registry add` + `apm update` against a registry
#                 peer over the fleet L2.
#   4. INSTALL  — `apm install bc` downloads a package off the wire
#                 (bc is deliberately NOT in the image's closure).
#   5. UPGRADE  — `apm image upgrade` authenticates a measured raw image,
#                 stages it into the inactive A/B slot, then the machine
#                 REBOOTS through UEFI and commits the new image and its
#                 re-evaluated host configuration.
#
# The target machine is the production server image plus the bundled
# aos-test-agent package — the boot and provisioning path is fully stock;
# only the package set carries the test agent that lets the harness drive
# the machine.
#
# Machines (lexicographic order: registry=192.168.50.10, target=.11):
#   registry: kernel-boot peer publishing the registry + static cache
#             (same shape as apm-registry-upgrade.nix), with the
#             server-2 toplevel and bc pre-staged in its store.
#   target:   image boot; identity is baked
#             into /etc, systemd-repart carves swap/var.
{
  lib,
  mkSystem,
  pkgs,
}: let
  candidateAgentUnit = pkgs.writeTextFile {
    name = "aos-install-image-agent-unit";
    destination = "/aos-test-agent.service";
    text = ''
      [Unit]
      Description=AOS VM Test Guest Agent
      RefuseManualStop=true

      [Service]
      Type=simple
      ExecStart=${pkgs.aos-test-agent}/share/aos-test-agent/aos-test-agent
      Restart=on-failure
      RestartSec=1
      Environment=PATH=${pkgs.coreutils}/bin:${pkgs.bash}/bin:${pkgs.systemd}/bin:${pkgs.systemd}/sbin
    '';
  };

  candidate = mkSystem [
    ../../systems/server-2.nix
    ../../systems/server-measured-boot.nix
    ../../systems/_server-test-packages.nix
    {
      # The upgrade candidate deliberately carries the fleet control agent in
      # its immutable root so the harness can reconnect after the UEFI reboot.
      # Keep the larger contract local to this test image; production server
      # variants retain their 512 MiB root budget.
      aos.image.budgets = {
        maxRootMiB = 640;
        # The measured-boot candidate also retains the Python HTTP upgrade
        # fixture. Its audited runtime closure is 813 MiB.
        maxRuntimeClosureMiB = 3072;
      };
      aos.boot.kernelParams = ["net.ifnames=0"];
      aos.networking.interfaces.fleet-eth0 = {
        matchMACAddress = "52:54:00:12:00:02";
        address = "192.168.50.11/24";
      };
      systemd.services.aos-test-agent = {
        description = "AOS VM Test Guest Agent";
        wantedBy = ["multi-user.target"];
        restartIfChanged = false;
        stopIfChanged = false;
        unitConfig.RefuseManualStop = true;
        serviceConfig = {
          Type = "simple";
          ExecStart = "${pkgs.aos-test-agent}/share/aos-test-agent/aos-test-agent";
          Restart = "on-failure";
          RestartSec = 1;
          Environment = "PATH=${pkgs.coreutils}/bin:${pkgs.bash}/bin:${pkgs.systemd}/bin:${pkgs.systemd}/sbin";
        };
      };
      systemd.services.aos-test-agent-bootstrap = {
        description = "Install the AOS VM test control channel";
        wantedBy = ["multi-user.target"];
        before = ["aos-eval.service"];
        stopOnRemoval = false;
        unitConfig.RefuseManualStop = true;
        serviceConfig.Type = "oneshot";
        script = ''
          ${pkgs.coreutils}/bin/mkdir -p /run/systemd/system
          ${pkgs.coreutils}/bin/ln -sfn ${candidateAgentUnit}/aos-test-agent.service \
            /run/systemd/system/aos-test-agent.service
          ${pkgs.systemd}/bin/systemctl daemon-reload
          ${pkgs.systemd}/bin/systemctl start aos-test-agent.service
        '';
      };
    }
  ];
  server2Top = candidate.config.system.build.toplevel;
  server2Image = candidate.config.system.build.image.raw;
  server2ImageDisk = candidate.config.system.build.imageArtifacts.raw.disk;
  server2ImageInfo = candidate.config.system.build.imageArtifacts.raw.info;

  targetSystem = mkSystem [
    ../../systems/server-verity.nix
    ../../systems/_server-test-packages.nix
    {
      # The registry workflow uses basic Git transport operations. Reuse the
      # runtime client without pulling development-language helpers into boot.
      environment.systemPackages = [pkgs.git-minimal];
      # The test packages and Git client exceed the production download
      # budget; keep the larger contract local to this fixture image.
      aos.image.budgets = {
        maxRootMiB = 640;
        maxDownloadMiB = 1024;
      };
    }
  ];

  # The server profile keeps the test fixtures and guest agent out of the
  # production image (bundle = mkDefault false; modules/profiles/server.nix).
  # Re-bundle per machine: the registry serves the fixtures, and the
  # image-boot target needs the agent payload in its raw image so the
  # harness can activate it on the first boot (lib/testing/fleet.nix).
  # server-test bundles the guest agent and the registry-workflow CLI tools
  # (git for the registry seed, curl/git for the target's clone + cache probe)
  # that image slimming dropped from the server profile. The registry machine
  # additionally re-bundles its fixtures; the image-boot target is plain
  # server-test (systems.server-test).
  serverWithRegistry = mkSystem [
    ../../systems/server-test.nix
    {
      aos.packages =
        lib.genAttrs
        ["aos-registry-server" "test-static-cache-server"]
        (name: {
          package = pkgs.${name};
          bundle = true;
        });
    }
  ];

  # Partition sizes (MiB). The root is a read-only erofs image (~200 MiB),
  # so the A/B root slots only need headroom for the base image — not the
  # whole disk. The freed space goes to /var, which holds the writable Nix
  # store overlay and all mutable state. CI uses a smaller A/B layout —
  # same shape, same labels.
  rootSizeMiB = 1024;
  swapSizeMiB = 1024;
  diskSizeMiB = 32768;
in {
  name = "install-from-image";
  # First boot does real partitioning + mkfs; the publish step
  # zstd-compresses the full server-2 closure; the upgrade pulls the
  # generation delta over the L2; then a full UEFI reboot. Budgeted
  # like apm-registry-upgrade plus the reboot.
  timeout = 3000;
  # Hardened guest-memory initialization can take several minutes before the
  # image's agent starts; first-boot services continue after that handshake.
  bootTimeout = 900;
  systemReadyTimeout = 300;

  machines = {
    registry = {
      system = serverWithRegistry;
      # Kernel boot with baked /var matches apm-registry-upgrade.
      packages = ["aos-registry-server" "test-static-cache-server"];
      # Runtime package config is projected from the trusted host input.
      # Bundling the registry only supplies its payload and configuration module.
      metadata."host.nix" = ''
        {
          aos.networking.hostName = "registry";
          aos.apm.desiredPackages = ["aos-registry-server" "test-static-cache-server"];
          "aos-registry-server".enable = true;
        }
      '';
      extraModules = [
        {
          # The read-only cache bind must exist before socket activation; the
          # publication step fills it later without granting the server writes.
          environment.etc."tmpfiles.d/fleet-registry-cache.conf".text = ''
            d /var/lib/sysreg-cache 0755 root root - -
          '';
        }
      ];
      extraClosures = [
        server2Top
        server2Image
        server2ImageDisk
        server2ImageInfo
        pkgs.bc
        pkgs.aos.apr
        pkgs.gawk
        pkgs.secure-boot-test-keys
        pkgs.sbsigntools
        pkgs.binutils
        pkgs.systemd
      ];
      # Static cache of the full closure lands under /var/lib/sysreg-cache, and
      # publish/cache generation stages rewritten store paths in the /nix
      # overlay upper on /var. Keep this aligned with apm-registry-upgrade's
      # producer headroom as the server closure grows.
      varSizeMiB = 12288;
      # `apr cache generate` zstd-compresses the full server-2 + bc closure
      # (~1.5 GiB) while the image-boot target hammers the same host with UEFI
      # partitioning/mkfs. At the 2 GiB default the producer's working set
      # (closure + OS) thrashes page cache and the publish overruns the 1200 s
      # agent deadline; 6 GiB keeps the closure resident. This is the one
      # machine in the fleet that genuinely needs more than the default — every
      # other VM runs at 2 GiB (see lib/testing/fleet-spec.nix `memoryMiB`).
      memoryMiB = 6144;
    };

    target = {
      system = targetSystem;
      bootMode = "image";
      # systemd-repart carves swap and var (and
      # the reserved root-b slot) in the trailing free space of the grown
      # per-run image disk; per-VM identity + the guest agent are baked into
      # the image /etc via extendModules (lib/testing/fleet.nix).
      imageDiskMiB = diskSizeMiB;
      packages = ["aos-test-agent"];
      # The upgrade leg imports the gen-2 closure delta (NAR decompress + nix
      # import) into the /nix overlay on /var; extra RAM keeps that working set
      # in page cache so it finishes within the deadline on a loaded builder.
      memoryMiB = 8192;
      tpm = true;
    };
  };

  testScript =
    # python
    ''
      APM = ${builtins.toJSON "${pkgs.aos.apm}/bin/apm"}
      APR = ${builtins.toJSON "${pkgs.aos.apr}/bin/apr"}
      BC_PKG = ${builtins.toJSON "${pkgs.bc}"}
      BINUTILS_PKG = ${builtins.toJSON "${pkgs.binutils}"}
      COREUTILS_PKG = ${builtins.toJSON "${pkgs.coreutils}"}
      CURL = ${builtins.toJSON "${pkgs.curl}/bin/curl"}
      DISK_SIZE_MIB = ${toString diskSizeMiB}
      EFITOOLS_PKG = ${builtins.toJSON "${pkgs.efitools}"}
      GAWK_PKG = ${builtins.toJSON "${pkgs.gawk}"}
      GIT_MINIMAL_PKG = ${builtins.toJSON "${pkgs.git-minimal}"}
      NIX_PKG = ${builtins.toJSON "${pkgs.nix}"}
      ROOT_SIZE_MIB = ${toString rootSizeMiB}
      SBSIGNTOOLS_PKG = ${builtins.toJSON "${pkgs.sbsigntools}"}
      SECURE_BOOT_TEST_KEYS = ${builtins.toJSON "${pkgs.secure-boot-test-keys}"}
      SERVER2_IMAGE = ${builtins.toJSON "${server2Image}"}
      SERVER2_IMAGE_DISK = ${builtins.toJSON "${server2ImageDisk}"}
      SERVER2_IMAGE_INFO = ${builtins.toJSON "${server2ImageInfo}"}
      SERVER2_TOP = ${builtins.toJSON "${server2Top}"}
      SYSTEMD_PKG = ${builtins.toJSON "${pkgs.systemd}"}
      UTIL_LINUX_PKG = ${builtins.toJSON "${pkgs.util-linux}"}
    ''
    + builtins.readFile ./_install-from-image.py;
}
