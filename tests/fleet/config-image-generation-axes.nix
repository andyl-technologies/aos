# Generation and image-axis acceptance.
#
# Exercises the production image publisher, A/B stage and boot path, first-boot
# evaluation, live configuration activation, and rollback porcelain.
{
  lib,
  mkSystem,
  pkgs,
  systems,
}: let
  candidate = mkSystem [
    ../../systems/server-verity.nix
    ../../systems/_server-test-packages.nix
    ../../systems/_fleet-transition-test.nix
    {
      aos.system.version = "9999.0.0-generation-axes-candidate";
      # The transition fixture exercises evaluator and image compatibility;
      # its retained configuration already supplies every selected package.
      # Keep the candidate image focused on that contract instead of baking
      # unused optional host-policy closures into the OTA payload.
      aos.image.hostConfigClosures = lib.mkForce [];
      # Both targets must reach the authenticated registry before installing
      # the candidate's retained native image artifacts.
      aos.networking.interfaces.fleet-target = {
        matchMACAddress = "52:54:00:12:00:03";
        address = "192.168.50.12/24";
      };
    }
  ];
  candidateTop = candidate.config.system.build.toplevel;
  candidateImage = candidate.config.system.build.image.raw;
  candidateImageDisk = candidate.config.system.build.imageArtifacts.raw.disk;
  candidateImageInfo = candidate.config.system.build.imageArtifacts.raw.info;

  # Image-mode machines do not consume fleet `extraClosures`. The test driver
  # clones the authenticated registry in each guest, so make the AOS-built Git
  # package part of the test images themselves.
  targetBase = mkSystem [
    ../../systems/server-verity.nix
    ../../systems/_server-test-packages.nix
    ../../systems/_fleet-transition-test.nix
    {
      # Git is image-bundled fixture tooling for cloning the authenticated
      # registry. Seeding that profile uses the AOS binutils helper in the
      # initrd. Declare both fixture roots so their interpreter and development
      # dependencies remain covered by the test-only artifact allowance.
      # The corresponding EROFS fixture root measures 670 MiB.
      aos.image.budgets.maxRootMiB = 704;
      # Full Git, its interpreters, and the test agent bring this fixture's
      # runtime closure to 1,015 MiB; production images keep their own limits.
      aos.image.budgets.maxRuntimeClosureMiB = 3072;
      # The signed A/B fixture compresses to 836 MiB with those test tools.
      aos.image.budgets.maxDownloadMiB = 864;
      aos.image.testArtifactRoots = [pkgs.binutils pkgs.git];
      environment.systemPackages = [pkgs.git];
      # This acceptance test runs three guests while generating and serving a
      # full closure. Give evaluation enough wall time on shared CI builders;
      # production systems retain the normal service limit.
      aos.services."control-plane.aos-activate".lifecycle.start_timeout_millis = lib.mkForce 600000;
      # A resolver blocked in the synthetic multicast network can remain in
      # uninterruptible I/O while systemd tears the guest down. Do not spend
      # the production-wide stop timeout on that unrelated test transport
      # artifact before exercising the next boot.
      systemd.services."systemd-resolved".serviceConfig.TimeoutStopSec =
        lib.mkForce "10s";
    }
  ];
  registrySystem = mkSystem [
    ../../systems/server-test.nix
    {
      aos.packages =
        lib.genAttrs
        ["aos-registry-server" "test-static-cache-server"]
        (name: {
          package = pkgs.${name};
          bundle = true;
        });
      # The static server binds this directory before publication fills it.
      environment.etc."tmpfiles.d/fleet-registry-cache.conf".text = ''
        d /var/lib/sysreg-cache 0755 root root - -
      '';
    }
  ];
in {
  name = "config-image-generation-axes";
  timeout = 5400;
  # Three concurrent Secure Boot guests can spend several minutes in firmware
  # when a KVM builder is under I/O pressure. Keep the initial readiness budget
  # separate from the tighter per-transition reboot assertions below.
  bootTimeout = 1200;
  systemReadyTimeout = 300;

  machines = {
    registry = {
      system = registrySystem;
      packages = ["aos-registry-server" "test-static-cache-server"];
      metadata."host.nix" = ''
        {
          aos.networking.hostName = "registry";
          aos.apm.desiredPackages = ["aos-registry-server" "test-static-cache-server"];
          "aos-registry-server".enable = true;
          "test-static-cache-server".enable = true;
        }
      '';
      extraClosures = [
        pkgs.aos.apr
        candidateTop
        candidateImage
        candidateImageDisk
        candidateImageInfo
        pkgs.secure-boot-test-keys
        pkgs.sbsigntools
        pkgs.binutils
        pkgs.git
        pkgs.openssh
        pkgs.systemd
        pkgs.e2fsprogs
        pkgs.util-linux
      ];
      varSizeMiB = 12288;
      # Cache publication writes several GiB of NARs before the target imports
      # them. Use a fresh sparse disk so staging does not amplify writes through
      # the registry VM's reflinked system disk.
      extraDisks = [
        {
          interface = "scsi";
          sizeMiB = 8192;
          serial = "aos-cache";
        }
      ];
      memoryMiB = 6144;
    };

    target = {
      system = targetBase;
      bootMode = "image";
      imageDiskMiB = 24576;
      # Importing the complete authenticated system closure briefly runs APM,
      # nix-store, and the boot evaluator together. Avoid swapping core system
      # services while the test immediately exercises a real reboot.
      memoryMiB = 8192;
      tpm = true;
      metadata."host.nix" = import ./_native-runtime-source.nix {
        inherit pkgs;
        hostname = "axis-one";
        value = "one";
        filePath = "config-generation-axis";
        fileContent = "one\n";
      };
    };
  };

  testScript =
    # python
    ''
      APM = ${builtins.toJSON "${pkgs.aos.apm}/bin/apm"}
      APR = ${builtins.toJSON "${pkgs.aos.apr}/bin/apr"}
      BINUTILS_PKG = ${builtins.toJSON "${pkgs.binutils}"}
      CANDIDATE_IMAGE = ${builtins.toJSON "${candidateImage}"}
      CANDIDATE_IMAGE_DISK = ${builtins.toJSON "${candidateImageDisk}"}
      CANDIDATE_IMAGE_INFO = ${builtins.toJSON "${candidateImageInfo}"}
      CANDIDATE_TOP = ${builtins.toJSON "${candidateTop}"}
      COREUTILS_PKG = ${builtins.toJSON "${pkgs.coreutils}"}
      E2FSPROGS_PKG = ${builtins.toJSON "${pkgs.e2fsprogs}"}
      GIT_PKG = ${builtins.toJSON "${pkgs.git}"}
      JQ = ${builtins.toJSON "${pkgs.jq}/bin/jq"}
      NIX_PKG = ${builtins.toJSON "${pkgs.nix}"}
      OPENSSH_PKG = ${builtins.toJSON "${pkgs.openssh}"}
      RUNTIME = ${builtins.toJSON "${pkgs.aos.packageRuntime}/bin/aos-package-runtime"}
      SBSIGNTOOLS_PKG = ${builtins.toJSON "${pkgs.sbsigntools}"}
      SECOND_SOURCE = ${builtins.toJSON (import ./_native-runtime-source.nix {
        inherit pkgs;
        hostname = "axis-two";
        value = "two";
        filePath = "config-generation-axis";
        fileContent = "two\n";
      })}
      SYSTEMD_PKG = ${builtins.toJSON "${pkgs.systemd}"}
      UTIL_LINUX_PKG = ${builtins.toJSON "${pkgs.util-linux}"}
    ''
    + builtins.readFile ./_guest_fs_common.py
    + "\n"
    + builtins.readFile ./_config-image-generation-axes.py;
}
