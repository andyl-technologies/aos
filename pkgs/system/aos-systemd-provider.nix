##! Native AOS handler for package-owned systemd abilities.
{
  lib,
  mkAosBazelFirstPartyPackage,
  gcc-libs,
  libssh2,
  openssl,
  sqlite,
  tpm2-tools,
  zlib,
  zstd,
}: let
  version = "0.1.0";
in
  mkAosBazelFirstPartyPackage {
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
      role = "public-package";
    };
    pname = "aos-systemd-provider";
    inherit version;
    packageLabel = "//crates/activation/aos-activation-systemd:systemd_provider_package";
    smokeTest = lib.qualification.providerExecutableProbe {
      name = "aos-systemd-provider";
      entryPoint = "bin/aos-systemd-native-resource-provider";
    };

    runtimeDeps = [gcc-libs libssh2 openssl sqlite tpm2-tools zlib zstd];

    meta = {
      description = "Native systemd resource handlers and retained platform tools";
      homepage = "https://github.com/andyl/andyl-os";
      license = "Apache-2.0";
      mainProgram = "aos-systemd-native-resource-provider";
    };
  }
