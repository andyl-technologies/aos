##! systems/aos-experimental-staging.nix — Experimental artifacts for the staging Hub
{
  lib,
  pkgs,
  ...
}: {
  imports = [./aos-experimental.nix];

  # Destination identity is baked before signing so consumers use the same
  # deployment that publishes the immutable disk and OCI artifacts.
  # Static fallback for local evaluation; release builds pass `releaseVersion`.
  aos.system.version = "2026.9.0-dev.20260928.8";
  # Reserve initrd space for signed kernel modules before embedding it in the
  # signed EFI payloads. On AArch64, CMS signatures push the compressed initrd
  # to ~176.4 MiB and the UKI with its uncompressed kernel to ~237 MiB.
  aos.image.budgets.maxInitrdMiB =
    if pkgs.stdenv.hostPlatform.constraints.cpu == "aarch64"
    then 192
    else 160;
  # The ESP retains both normal and recovery UKIs with filesystem headroom.
  aos.image.budgets.maxBootExecutableMiB =
    if pkgs.stdenv.hostPlatform.constraints.cpu == "aarch64"
    then 256
    else 224;
  aos.image.budgets.maxFirmwarePartitionMiB = 768;

  # Locale data and the complete libc utility interpreter increase the root
  # payload. Size staging partitions for that payload before external signing.
  aos.image.budgets.maxRootMiB = 768;
  aos.image.budgets.maxDownloadMiB = 1280;
  aos.image.budgets.maxConvertedDownloadMiB = 1792;
  aos.image.budgets.maxRecoveryBundleMiB = 1792;

  aos.release = {
    registryOrigin = "https://cdn.aos.staging.andyl.org";
    hubUrl = "https://aos.staging.andyl.org";
  };
}
