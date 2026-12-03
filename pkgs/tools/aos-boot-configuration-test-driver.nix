##! Builds the source-built native boot adoption acceptance harness.
{
  mkAosBazelFirstPartyPackage,
  gcc-libs,
  openssl,
  sqlite,
  libssh2,
  zlib,
  zstd,
}:
mkAosBazelFirstPartyPackage {
  pname = "aos-boot-configuration-test-driver";
  version = "0";
  platformSupport = {
    build = [
      {
        abi = ["gnu"];
        os = ["linux"];
      }
    ];
    host = [
      {
        abi = ["gnu"];
        cpu = ["x86_64" "aarch64"];
        os = ["linux"];
      }
    ];
    target = [];
    role = "build-input";
  };
  packageLabel = "//crates/packages/aos-package-manager:boot_configuration_test_driver_package";
  runtimeDeps = [gcc-libs openssl sqlite libssh2 zlib zstd];
  meta = {
    description = "Checks native boot metadata source adoption and recovery";
    license = "Apache-2.0";
  };
}
