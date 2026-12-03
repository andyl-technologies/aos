##! Builds the production package-evaluation fixture driver from source.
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
  pname = "native-config-evaluation-driver";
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
  packageLabel = "//crates/packages/aos-package-manager:evaluation_driver_package";
  runtimeDeps = [gcc-libs openssl sqlite libssh2 zlib zstd];
  meta = {
    description = "Exercises admitted native package evaluation without activating effects";
    license = "Apache-2.0";
    mainProgram = "package_deployment_check";
  };
}
