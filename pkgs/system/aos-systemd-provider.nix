##! Native AOS handler for package-owned systemd abilities.
{
  lib,
  mkAosBazelPackage,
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
  mkAosBazelPackage {
    platformSupport = lib.packagePlatform.presets.linuxPublic;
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
