##! aos-filesystem-provider - package-owned mutable filesystem realization
{
  lib,
  mkAosBazelFirstPartyPackage,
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
    pname = "aos-filesystem-provider";
    packageName = "aos-activation-filesystem";
    inherit version;
    packageLabel = "//crates/activation/aos-activation-filesystem:package";
    smokeTest = lib.qualification.providerExecutableProbe {
      name = "aos-filesystem-provider";
      entryPoint = "bin/aos-filesystem-provider";
    };

    runtimeDeps = [];
    module = ./_aos-filesystem-provider;

    meta = {
      description = "Authenticated AOS storage and filesystem-entry provider";
      homepage = "https://github.com/andyl/andyl-os";
      license = "Apache-2.0";
      mainProgram = "aos-filesystem-provider";
    };
  }
