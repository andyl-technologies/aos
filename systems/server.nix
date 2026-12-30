##! systems/server.nix — Server golden image
##!
##! Builds a server image suitable for cloud/datacenter deployment.
##! The image fixes only boot/storage capabilities. Runtime role, services,
##! security policy, users, and desired packages come from host.nix.
##!
##! Buildable with empty config root — all required options have defaults.
{
  lib,
  packageModulesAvailable ? false,
  pkgs,
  ...
}: {
  imports =
    lib.optionals (!packageModulesAvailable) [../pkgs/system/_aos-host-policy/baseline/boot-policy.nix]
    ++ [
      ./_artifact-backend.nix
      ./_base-packages.nix
      ./_full-host-budgets.nix
      ./_image-builder.nix
      ./_kernel.nix
      ./_system-manager.nix
    ];

  # Image capability: immutable root with writable state provisioned on /var.
  aos.image.enable = true;
  # Headless server and cloud images skip the interactive UEFI menu pause;
  # operators can still override aos.boot.loaderTimeout or hold Space at boot.
  aos.boot.loaderTimeout = lib.mkDefault 0;
  aos.filesystems.zfs.enable = lib.mkDefault false;
  # The signed/measured boot executable authenticates the evaluator's root.
  aos.filesystems.rootFsType = lib.mkDefault "erofs";
  aos.filesystems.rootReadOnly = lib.mkDefault true;

  # Arm's uncompressed kernel (~60 MiB) and complete runtime need larger server
  # allowances than x86_64. Signing the ~8,400 kernel modules during external
  # finalization adds ~21 MiB of CMS signatures to the compressed initrd
  # (~176.4 MiB) and grows the signed UKI to ~237 MiB; the 768 MiB ESP retains
  # both normal and recovery A/B UKIs with filesystem headroom. Keep edge
  # policy and the native x86 allowances separate.
  aos.image.budgets = lib.mkIf (pkgs.stdenv.hostPlatform.constraints.cpu == "aarch64") {
    maxRootMiB = 768;
    maxRuntimeClosureMiB = lib.mkDefault 1152;
    maxInitrdMiB = lib.mkDefault 192;
    maxBootExecutableMiB = lib.mkDefault 256;
    maxFirmwarePartitionMiB = 768;
    maxDownloadMiB = 1280;
    maxConvertedDownloadMiB = lib.mkDefault 1792;
  };

  # The service modules retain backwards-compatible enabled defaults. Keep
  # the golden image policy-neutral at a weaker priority so authenticated
  # host.nix or aos.roles.server/aos.roles.edge can select runtime services
  # without rebuilding the image.
  aos.activation.stages.host.configuration = ["${pkgs.aos-host-policy.module}/baseline/server.nix"];

  # Image capability: support encrypted state/swap selected by host policy.
}
