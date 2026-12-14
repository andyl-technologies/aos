##! tests/containers/default.nix — Non-VM OCI container qualification check tree.
{
  pkgs,
  lib,
  discoverSystems,
  mkFixtureSystem,
  hostPlatform,
  containerImages,
}: rec {
  phase0 = import ./phase0.nix {
    inherit pkgs lib;
    bakedRoots = discoverSystems.server.config.aos.containers.definitions.aos.packageRoots;
  };
  eval = import ./eval.nix {
    inherit pkgs lib;
    mkSystem = mkFixtureSystem;
    serverModule = ../../systems/server.nix;
    experimentalModule = ../../systems/aos-experimental.nix;
    aosSystem = hostPlatform.system;
  };
  oci-builders = import ./oci-builders.nix {inherit pkgs lib;};
  evidence-platforms = import ./evidence-platforms.nix {inherit pkgs;};
  evidence = import ./evidence.nix {
    inherit pkgs lib;
    inherit (containerImages.aos.checks) evidence evidenceRepeat;
    image = containerImages.aos.ociIndex;
  };
  runtime = import ./runtime.nix {
    inherit pkgs lib;
    containerImage = containerImages.aos;
    aosSystem = hostPlatform.system;
    bakedRoots = discoverSystems.server.config.aos.containers.definitions.aos.packageRoots;
    # These are negative exact-path assertions, not test dependencies. Drop
    # string context so proving their absence does not build or retain the
    # bootable system artifacts the container deliberately excludes.
    forbiddenRuntimeRoots =
      map
      (root: builtins.unsafeDiscardStringContext (builtins.toString root))
      [
        discoverSystems.server.config.system.build.kernel
        discoverSystems.server.config.system.build.initrd
        discoverSystems.server.config.system.build.toplevel
      ];
    systemIdentity = {
      inherit
        (discoverSystems.server.config.aos.system)
        name
        version
        stateVersion
        moduleAbi
        ;
    };
  };
  aos-runtime-closure = containerImages.aos.checks.runtimeAudit;
  shell = import ./shell.nix {inherit pkgs lib;};
  production-reproducibility = containerImages.aos.checks.reproducibility;
  all = pkgs.mkDerivation {
    pname = "aos-container-checks-all";
    version = "1";
    src = null;
    buildDeps = [
      phase0
      eval
      oci-builders
      evidence-platforms
      evidence
      runtime
      shell
      aos-runtime-closure
      production-reproducibility
    ];
    outputChecks.out = {};
    phases = [
      {
        name = "aggregate";
        script = ''
          mkdir -p "$out"
          printf '%s\n' PASS > "$out/result"
        '';
      }
    ];
    meta.description = "Aggregate production AOS container qualification";
  };
}
