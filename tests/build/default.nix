##! tests/build/default.nix — Build, toolchain, and realized-closure check suite.
{
  lib,
  pkgs,
  buildPackages,
  system,
  crossSystem,
  buildPlatform,
  hostPlatform,
  sharedBazelCacheDir,
  mkFixtureSystem,
  serverSystem,
  discoverSystems,
  mkAggregateCheck,
  renderedEvalSuites,
  configProvenanceChecks,
  config-eval,
  config-materialize,
  boot-configuration,
  native-projection-input,
  image-metadata,
  darling-harness,
  config-manifest,
  system-structure-variants,
  release-eval ? null,
}: let
  toolchain-boundaries = import ./toolchain-boundaries.nix {
    pkgs = buildPackages;
    inherit buildPlatform;
    # Linux qualification includes its architecture-transition tiers.
    # Darwin uses the native build ladder and a separate hosted toolchain.
    hostPlatform =
      if hostPlatform.isLinux
      then hostPlatform
      else buildPlatform;
  };
  native-sandbox-boundary = import ./native-sandbox-boundary.nix {
    pkgs = buildPackages;
  };
  aos-dev-cli = import ./aos-dev-cli.nix {inherit pkgs;};
  crossAarch64 =
    if crossSystem == null && buildPlatform.system == "x86_64-linux"
    then
      import ../.. {
        inherit system;
        crossSystem = "aarch64-linux";
      }
    else null;
  bazel = import ./bazel.nix {
    pkgs = buildPackages;
    crossAarch64Pkgs =
      if crossAarch64 != null
      then crossAarch64.pkgs
      else null;
    inherit sharedBazelCacheDir;
  };
  aos-cloud-vm = import ./aos-cloud-vm.nix {inherit pkgs;};
  accache = import ./accache.nix {
    inherit lib;
    pkgs = buildPackages;
  };
  vm-artifacts = import ./vm-artifacts.nix {inherit pkgs lib;};
  image-reproducibility = import ./image-reproducibility.nix {inherit pkgs lib;};
  aos-dev-cache-identity = import ./aos-dev-cache-identity.nix {
    inherit pkgs system crossSystem;
  };
  bazel-local-backend = import ./bazel-local-backend.nix {
    inherit pkgs lib system crossSystem;
  };
  bootstrap-seed =
    if buildPlatform.isLinux && buildPlatform.isx86_64
    then import ./bootstrap-seed.nix {pkgs = buildPackages;}
    else null;
  artifact-consumption =
    if hostPlatform.isLinux && hostPlatform.is64bit
    then import ./artifact-consumption.nix {inherit pkgs lib;}
    else null;
  critical-pkgs = import ./critical-pkgs.nix {inherit pkgs lib;};
  cross-platform-foundation = import ./cross-platform-foundation.nix {
    pkgs = buildPackages;
  };
  darwin-cross-smoke = import ./darwin-cross-smoke.nix {
    pkgs = buildPackages;
  };
  darwin-language-toolchains = import ./darwin-language-toolchains.nix {
    pkgs = buildPackages;
  };
  darwin-interpreters = import ./darwin-interpreters.nix {
    pkgs = buildPackages;
  };
  darwin-package-matrix = import ./darwin-package-matrix.nix {
    pkgs = buildPackages;
  };
  gcc-config-shell = import ./mk-gcc-config-shell.nix {inherit pkgs lib;};
  hardening-probe = import ./hardening-probe.nix {inherit pkgs lib;};
  kernel-config = import ./kernel-config.nix {inherit pkgs lib;};
  aarch64-kernel-config =
    if crossAarch64 != null
    then
      import ./kernel-config.nix {
        pkgs = crossAarch64.pkgs;
        inherit lib;
      }
    else if hostPlatform.system == "aarch64-linux"
    then kernel-config
    else null;
  rootfs-kernel-modules = import ./rootfs-kernel-modules.nix {inherit pkgs lib;};
  python-bytecode = import ./python-bytecode.nix {pkgs = buildPackages;};
  linux-cross-smoke = import ./linux-cross-smoke.nix {
    pkgs = buildPackages;
  };
  linux-hosted-toolchain = import ./linux-hosted-toolchain.nix {
    pkgs = buildPackages;
  };
  linux-hosted-llvm = builtins.listToAttrs (map (version: {
    name = "llvm-${version}";
    value = import ./linux-hosted-toolchain.nix {
      pkgs = buildPackages;
      llvmVersion = version;
    };
  }) ["17" "18" "19" "20" "21" "22"]);
  linux-hosted-rust = builtins.listToAttrs (map (name: {
    inherit name;
    value = import ./linux-hosted-toolchain.nix {
      pkgs = buildPackages;
      rustPackage = name;
    };
  }) ["rust-1_74" "rust"]);
  linux-workerd = import ./linux-workerd.nix {
    pkgs = buildPackages;
  };
  package-platform-support = import ./package-platform-support.nix {
    pkgs = buildPackages;
  };
  package-platform-declarations = import ./package-platform-declarations.nix {
    pkgs = buildPackages;
  };
  release-inventory-boundary = import ./release-inventory-boundary.nix {
    inherit pkgs;
    platform = pkgs.stdenv.hostPlatform.system;
    releasePackageInventory = pkgs.platformSupport.releaseInventory pkgs.allPackageNames;
  };
  release-schema-contract =
    if release-eval != null
    then
      import ./release-schema-contract.nix {
        inherit pkgs;
        releaseEval = release-eval;
      }
    else null;
  runtime-python-outputs = import ./runtime-python-outputs.nix {
    pkgs = buildPackages;
  };
  propagated-dependency-closure = import ./propagated-dependency-closure.nix {
    pkgs = buildPackages;
  };
  structured-attrs-export = import ./structured-attrs-export.nix {
    pkgs = buildPackages;
  };
  external-image-assembly = import ./external-image-assembly.nix {
    inherit pkgs lib;
    mkSystem = mkFixtureSystem;
  };
  initrd-module-hardlinks = import ./initrd-module-hardlinks.nix {inherit pkgs lib;};
  esp-population = import ./esp-population.nix {inherit pkgs;};
  initrd-stage-contract = import ./initrd-stage-contract.nix {
    inherit pkgs lib;
    mkSystem = mkFixtureSystem;
  };
  native-stage-replay = let
    replayChecks = import ./native-stage-replay.nix {
      inherit lib;
      config = serverSystem.config;
    };
  in
    assert builtins.all (value: value) (builtins.attrValues replayChecks);
      pkgs.writeTextFile {
        name = "aos-native-stage-replay";
        destination = "/result.json";
        text = builtins.toJSON replayChecks;
      };
  native-profile-replay = let
    replayChecks = import ./native-profile-replay.nix {
      inherit lib;
      system = serverSystem;
      systems = discoverSystems;
    };
    checkAll = value:
      if builtins.isAttrs value
      then builtins.all checkAll (builtins.attrValues value)
      else value == true;
  in
    assert checkAll replayChecks;
      pkgs.writeTextFile {
        name = "aos-native-profile-replay";
        destination = "/result.json";
        text = builtins.toJSON replayChecks;
      };
  initrd-native-inputs = serverSystem.config.system.build.initrdDeploymentBundle;
  host-native-inputs = serverSystem.config.system.build.hostDeploymentBundle;
  native-module-roots = import ./native-module-roots.nix {
    inherit pkgs;
    system = serverSystem;
  };
  systemd-verity = import ../abilities/systemd-verity.nix {inherit pkgs lib;};

  # Experimental variants leave signing to the release finalizer, so Nix has
  # no final image for the signed-artifact budget check. Keep the exemption
  # explicit: any other missing check must stop whole-check evaluation.
  imageBudgetExemptSystemNames = [
    "aos-experimental"
    "aos-experimental-staging"
  ];
  systemsMissingImageBudgets = builtins.filter (
    name: !(discoverSystems.${name}.checks ? image-budget)
  ) (builtins.attrNames discoverSystems);
  invalidImageBudgetExemptions =
    builtins.filter (
      name:
        !discoverSystems.${name}.config.aos.boot.secureBoot.externalFinalization.enable
        || discoverSystems.${name}.build.unsignedImageAssembly == null
    )
    imageBudgetExemptSystemNames;
  imageBudgetSystems =
    if systemsMissingImageBudgets != imageBudgetExemptSystemNames
    then
      throw ''
        golden image budget inventory mismatch: expected exemptions ${builtins.toJSON imageBudgetExemptSystemNames}, found ${builtins.toJSON systemsMissingImageBudgets}
      ''
    else if invalidImageBudgetExemptions != []
    then
      throw ''
        golden image budget exemptions must produce an external-finalization assembly: ${builtins.toJSON invalidImageBudgetExemptions}
      ''
    else builtins.removeAttrs discoverSystems imageBudgetExemptSystemNames;
  golden-image-budgets = lib.mapAttrs (_: sys: sys.checks.image-budget) imageBudgetSystems;

  aarch64-signed-image-budget =
    if crossAarch64 != null
    then
      import ./signed-image-budget.nix {
        inherit lib buildPackages;
        targetPackages = crossAarch64.pkgs;
        targetModules = crossAarch64.modules;
        systemModule = ../../systems/server.nix;
        systemName = "server";
        targetSystem = "aarch64-linux";
        expectedElfMachine = 183;
        expectedElfMachineName = "EM_AARCH64";
      }
    else if hostPlatform.system == "aarch64-linux"
    then
      import ./signed-image-budget.nix {
        inherit lib buildPackages;
        targetPackages = pkgs;
        targetModules = import ../../modules;
        systemModule = ../../systems/server.nix;
        systemName = "server";
        targetSystem = "aarch64-linux";
        expectedElfMachine = 183;
        expectedElfMachineName = "EM_AARCH64";
      }
    else null;
  x86_64-signed-image-budget =
    if hostPlatform.system == "x86_64-linux"
    then
      import ./signed-image-budget.nix {
        inherit lib buildPackages;
        targetPackages = pkgs;
        targetModules = import ../../modules;
        systemModule = ../../systems/aos-experimental.nix;
        systemName = "aos-experimental";
        targetSystem = "x86_64-linux";
        expectedElfMachine = 62;
        expectedElfMachineName = "EM_X86_64";
      }
    else null;
in
  {
    inherit
      toolchain-boundaries
      native-sandbox-boundary
      aos-dev-cli
      bazel
      aos-cloud-vm
      aos-dev-cache-identity
      bazel-local-backend
      accache
      python-bytecode
      image-reproducibility
      vm-artifacts
      artifact-consumption
      native-module-roots
      critical-pkgs
      cross-platform-foundation
      darwin-cross-smoke
      darwin-interpreters
      darwin-language-toolchains
      darwin-package-matrix
      external-image-assembly
      gcc-config-shell
      esp-population
      hardening-probe
      host-native-inputs
      initrd-native-inputs
      initrd-module-hardlinks
      initrd-stage-contract
      native-stage-replay
      native-profile-replay
      kernel-config
      aarch64-kernel-config
      rootfs-kernel-modules
      linux-cross-smoke
      linux-hosted-toolchain
      linux-hosted-llvm
      linux-hosted-rust
      linux-workerd
      package-platform-declarations
      package-platform-support
      propagated-dependency-closure
      release-inventory-boundary
      runtime-python-outputs
      structured-attrs-export
      systemd-verity
      golden-image-budgets
      aarch64-signed-image-budget
      x86_64-signed-image-budget
      ;
    # These checks inspect realized closures, so keep them out of the pure
    # evaluation layer.
    inherit config-eval config-materialize boot-configuration native-projection-input image-metadata darling-harness;
    config-manifest = config-manifest;
    config-provenance = configProvenanceChecks.suites;
    rendered-evaluation = builtins.removeAttrs renderedEvalSuites ["rendered-system"];
    rendered-system = renderedEvalSuites.rendered-system;
    system-structure = system-structure-variants;

    all = mkAggregateCheck {
      pname = "aos-build-checks-all";
      buildDeps =
        lib.optional (bootstrap-seed != null) bootstrap-seed
        ++ lib.optional (artifact-consumption != null) artifact-consumption
        ++ lib.optional (release-schema-contract != null) release-schema-contract
        ++ [
          vm-artifacts
          toolchain-boundaries.all
          native-sandbox-boundary
          aos-dev-cli
          bazel.all
          aos-cloud-vm
          aos-dev-cache-identity
          bazel-local-backend
          accache
          python-bytecode
          native-module-roots
          critical-pkgs
          cross-platform-foundation
          darwin-cross-smoke
          darwin-interpreters
          darwin-language-toolchains
          darwin-package-matrix.all
          external-image-assembly
          gcc-config-shell
          esp-population
          initrd-module-hardlinks
          initrd-stage-contract
          native-stage-replay
          native-profile-replay
          kernel-config
          rootfs-kernel-modules
          linux-hosted-toolchain
          linux-workerd
          package-platform-declarations
          package-platform-support
          propagated-dependency-closure
          release-inventory-boundary
          runtime-python-outputs
          structured-attrs-export
          systemd-verity
          config-eval
          config-materialize
          boot-configuration
          native-projection-input
          image-metadata
          darling-harness
          config-manifest
          configProvenanceChecks.all
          renderedEvalSuites.rendered-system
        ]
        ++ builtins.attrValues (builtins.removeAttrs renderedEvalSuites ["rendered-system"])
        ++ builtins.attrValues hardening-probe
        ++ builtins.attrValues linux-hosted-llvm
        ++ builtins.attrValues linux-hosted-rust
        ++ builtins.attrValues golden-image-budgets
        ++ builtins.attrValues system-structure-variants
        ++ lib.optional (aarch64-kernel-config != null) aarch64-kernel-config
        ++ lib.optional (aarch64-signed-image-budget != null) aarch64-signed-image-budget
        ++ lib.optional (x86_64-signed-image-budget != null) x86_64-signed-image-budget;
      extraCheck = ''
        # Retain the cross-built AArch64 smoke output without treating it as
        # an executable build tool for this x86_64 aggregate.
        test -e ${linux-cross-smoke}
      '';
    };
  }
  // lib.optionalAttrs (bootstrap-seed != null) {inherit bootstrap-seed;}
  // lib.optionalAttrs (release-schema-contract != null) {inherit release-schema-contract;}
