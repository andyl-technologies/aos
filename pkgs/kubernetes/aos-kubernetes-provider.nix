##! aos-kubernetes-provider - K3s-owned typed object-set handler
{
  lib,
  mkAosBazelPackage,
}: let
  version = "0.1.0";
in
  mkAosBazelPackage {
    platformSupport = lib.packagePlatform.presets.linuxPublic;
    pname = "aos-kubernetes-provider";
    packageName = "aos-activation-kubernetes";
    inherit version;
    packageLabel = "//crates/activation/aos-activation-kubernetes:package";
    smokeTest = lib.qualification.providerExecutableProbe {
      name = "aos-kubernetes-provider";
      entryPoint = "bin/aos-kubernetes-provider";
    };

    runtimeDeps = [];

    meta = {
      description = "K3s-owned provider for typed Kubernetes object sets";
      license = "Apache-2.0";
      mainProgram = "aos-kubernetes-provider";
    };
  }
