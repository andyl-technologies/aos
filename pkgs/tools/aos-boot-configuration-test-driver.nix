##! Builds the source-built native boot adoption acceptance harness.
{
  lib,
  mkAosBazelPackage,
  gcc-libs,
  openssl,
  sqlite,
  libssh2,
  zlib,
  zstd,
}:
mkAosBazelPackage {
  pname = "aos-boot-configuration-test-driver";
  version = "0";
  platformSupport = lib.packagePlatform.presets.linuxBuildInput;
  packageLabel = "//crates/packages/aos-package-manager:boot_configuration_test_driver_package";
  runtimeDeps = [gcc-libs openssl sqlite libssh2 zlib zstd];
  meta = {
    description = "Checks native boot metadata source adoption and recovery";
    license = "Apache-2.0";
  };
}
