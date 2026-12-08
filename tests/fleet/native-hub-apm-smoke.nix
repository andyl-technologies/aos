# tests/fleet/native-hub-apm-smoke.nix -- Native Hub/APM production smoke test.
#
# Three independent AOS machines exercise the production boundary:
#
#   hub       native aos-hub systemd service, SQLite, local-fs placement
#   publisher APR authoring plus the managed Hub publication transaction
#   consumer  APM install/update/rollback and a system-scope OS upgrade
#
# The Hub is initialized without `--dev` or `--seed`. Its topology is created
# through authenticated, reviewed `aos hub` plans. Host-built fixture closures
# reach only the publisher through a read-only 9p store mount; they are absent
# from the consumer until APM downloads them from the Hub.
{
  lib,
  mkSystem,
  pkgs,
}: let
  fixture = import ./_native-hub-production.nix {inherit lib mkSystem pkgs;};
  publicationProject = import ./_container-publication-project.nix {
    inherit lib pkgs;
    packages = {
      hub-helper = fixture.helperV1;
      hub-tool = fixture.toolV1;
      nginx = pkgs.nginx;
      aos-hub = pkgs.aos-hub;
      aos-configuration-provider = pkgs.aos-configuration-provider;
    };
  };
  updateProject = import ./_container-publication-project.nix {
    inherit lib pkgs;
    packages = {
      hub-helper = fixture.helperV2;
      hub-tool = fixture.toolV2;
    };
  };
  upgradeToplevel = fixture.consumerUpgradeSystem.config.system.build.toplevel;
  upgradeImage = fixture.consumerUpgradeSystem.config.system.build.image.raw;
  upgradeImageDisk = fixture.consumerUpgradeSystem.config.system.build.imageArtifacts.raw.disk;
  upgradeImageInfo = fixture.consumerUpgradeSystem.config.system.build.imageArtifacts.raw.info;
  publisherClosureInfo = lib.build.closureInfo {inherit pkgs;} {
    rootPaths = [
      fixture.toolV1
      fixture.toolV2
      upgradeToplevel
      upgradeImage
      upgradeImageDisk
      upgradeImageInfo
      pkgs.nginx
      pkgs.aos-hub
      pkgs.binutils
      pkgs.sbsigntools
      pkgs.systemd
      publicationProject.project
      updateProject.project
    ];
    pname = "native-hub-publisher-closure-info";
  };
in {
  name = "native-hub-apm-smoke";
  # Fresh native-Hub publication intentionally transfers the complete raw
  # disk plus its A/B update payload directory. Slow KVM or 9p hosts can spend
  # well over twenty minutes in that one production-sized transaction before
  # the reboot/rollback checks begin.
  timeout = 5400;
  # All three production-sized images boot concurrently. On a contended KVM
  # builder, their guest clocks can advance substantially slower than wall
  # time during initrd repartitioning, so use the same allowance as reboots.
  bootTimeout = 600;

  machines = {
    consumer = {
      system = fixture.consumerSystem;
      bootMode = "image";
      # Cache and import the complete image closure before staging its slot.
      imageDiskMiB = 32768;
      # Rollforward overlaps package reconciliation and boot commit. The full
      # operator image needs room for both without killing either process.
      memoryMiB = 4096;
      varProvisioning = "repart";
    };
    hub = {
      system = fixture.hubSystem;
      bootMode = "image";
      imageDiskMiB = 16384;
      memoryMiB = 4096;
      varProvisioning = "repart";
    };
    publisher = {
      system = fixture.publisherSystem;
      bootMode = "image";
      hostStoreMount = true;
      # A production release host retains its APR checkout/cache while staging
      # another complete upload tree. Keep both on the writable data disk and
      # leave headroom for a full AOS closure plus its A/B image payload.
      imageDiskMiB = 32768;
      # Nix's canonical NAR writer can transiently exceed 6 GiB while hashing
      # the production-sized raw disk and A/B payload imported over 9p.
      memoryMiB = 8192;
      # Match the signed publisher's compression pool rather than serializing
      # its source preparation on the harness's two-CPU default.
      vcpuCount = 8;
      varProvisioning = "repart";
    };
  };

  testScript =
    # python
    ''
      HUB = ${builtins.toJSON fixture.hubUrl}
      REGISTRY = ${builtins.toJSON fixture.registryUrl}
      PROBE_PUBLIC_KEY = ${builtins.toJSON fixture.probePublicKey}
      AOS_PKG = ${builtins.toJSON (toString pkgs.aos)}
      APM_PKG = ${builtins.toJSON (toString pkgs.aos.apm)}
      APR_PKG = ${builtins.toJSON (toString pkgs.aos.apr)}
      JQ_PKG = ${builtins.toJSON (toString pkgs.jq)}
      CURL_PKG = ${builtins.toJSON (toString pkgs.curl)}
      CMP_PKG = ${builtins.toJSON (toString pkgs.diffutils)}
      NIX_PKG = ${builtins.toJSON (toString pkgs.nix)}
      UTIL_LINUX_PKG = ${builtins.toJSON (toString pkgs.util-linux)}
      COREUTILS_PKG = ${builtins.toJSON (toString pkgs.coreutils)}
      GAWK_PKG = ${builtins.toJSON (toString pkgs.gawk)}
      GIT_PKG = ${builtins.toJSON (toString pkgs.git)}
      GREP_PKG = ${builtins.toJSON (toString pkgs.grep)}
      SED_PKG = ${builtins.toJSON (toString pkgs.sed)}
      SYSTEMD_PKG = ${builtins.toJSON (toString pkgs.systemd)}
      SBSIGNTOOLS_PKG = ${builtins.toJSON (toString pkgs.sbsigntools)}
      BINUTILS_PKG = ${builtins.toJSON (toString pkgs.binutils)}
      TOOL_V1 = ${builtins.toJSON (toString fixture.toolV1)}
      HELPER_V1 = ${builtins.toJSON (toString fixture.helperV1)}
      TOOL_V2 = ${builtins.toJSON (toString fixture.toolV2)}
      HELPER_V2 = ${builtins.toJSON (toString fixture.helperV2)}
      NGINX = ${builtins.toJSON (toString pkgs.nginx)}
      NGINX_VERSION = ${builtins.toJSON pkgs.nginx.version}
      CONFIGURATION_PROVIDER = ${builtins.toJSON (toString pkgs.aos-configuration-provider)}
      AOS_HUB_PACKAGE = ${builtins.toJSON (toString pkgs.aos-hub)}
      UPGRADE_TOPLEVEL = ${builtins.toJSON (toString upgradeToplevel)}
      UPGRADE_IMAGE = ${builtins.toJSON (toString upgradeImage)}
      UPGRADE_IMAGE_DISK = ${builtins.toJSON (toString upgradeImageDisk)}
      UPGRADE_IMAGE_INFO = ${builtins.toJSON (toString upgradeImageInfo)}
      CLOSURE_INFO = ${builtins.toJSON (toString publisherClosureInfo)}
      PUBLICATION_PROJECT = ${builtins.toJSON (toString publicationProject.project)}
      UPDATE_PROJECT = ${builtins.toJSON (toString updateProject.project)}
      DEPENDENCY_PUBLICATION_ROOTS = ${builtins.toJSON (lib.concatMapStringsSep " " builtins.toString publicationProject.dependencyPublicationRoots)}
    ''
    + builtins.readFile ./_native-hub-apm-smoke.py;
}
