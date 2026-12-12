##! tests/checks.nix — Repository check-tree assembly and shared aggregate-check helper.
{
  lib,
  pkgs,
  buildPackages,
  system,
  crossSystem,
  buildPlatform,
  hostPlatform,
  isCrossBuild,
  sharedBazelCacheDir,
  containerPublicationInputsOverride,
  testing,
  mkSystem,
  mkFixtureSystem,
  mkPackageFixtureSystem,
  mkAbilityQualificationProjection,
  serverSystem,
  discoverSystems,
  containerImages,
  downstreamLib,
  nativeAdapterMatrix,
  nativeOperationSpec,
  releaseQualificationScenarios,
  releaseQualificationCaseScenarios,
}: let
  # Build a lightweight marker derivation that aggregates check dependencies
  # under a single buildable target.
  mkAggregateCheck = {
    pname,
    buildDeps ? [],
    extraCheck ? "",
  }:
    pkgs.mkDerivation {
      inherit pname buildDeps;
      version = "0";
      src = null;
      phases = [
        {
          name = "check";
          script = ''
            ${lib.optionalString (extraCheck != "") "${extraCheck}\n"}mkdir -p "$out"
            echo PASS > "$out/result"
          '';
        }
      ];
    };

  prefixAttrs = prefix: attrs:
    builtins.listToAttrs (
      map (name: {
        name = "${prefix}-${name}";
        value = attrs.${name};
      }) (builtins.attrNames attrs)
    );

  renderedEvalSuites = import ../lib/testing/eval.nix {
    inherit pkgs lib;
    mkDeployableSystem = mkSystem;
    mkSystem = mkFixtureSystem;
    system = serverSystem;
  };
  configProvenanceChecks = import ../lib/testing/config-provenance.nix {inherit pkgs;};

  # Single-VM checks use a writable ext4 test disk assembled by
  # lib/testing/vm.nix. Evaluate their system with the matching root contract;
  # the production server system remains EROFS + dm-verity and is exercised by
  # the image and fleet checks that construct its authenticated partition set.
  serverVmSystem = mkSystem {
    modules = [../systems/_server-vm.nix];
    systemName = "server-vm";
  };

  # APM/APR VM tests (headless Firecracker, registry + tracking + packages).
  apmTests = import ./vm/apm {inherit testing pkgs;};
  hubNativeOperationsTest = import ./vm/hub-native-operations.nix {
    inherit testing pkgs;
  };
  hubSettingsTest = import ./vm/hub-settings.nix {
    inherit testing pkgs;
  };

  # Package integration checks (Firecracker-based, defined on packages).
  packageChecks = builtins.foldl' (
    acc: name: let
      pkg = pkgs.${name};
    in
      if builtins.isAttrs pkg && pkg ? checks && builtins.isFunction pkg.checks
      then
        acc
        // prefixAttrs name (
          pkg.checks (builtins.intersectAttrs (builtins.functionArgs pkg.checks) {
            inherit testing pkgs;
            mkSystem = mkPackageFixtureSystem;
            self = pkg;
          })
        )
      else acc
  ) {} (builtins.attrNames pkgs);

  apmInstallAtBootCheck = import ../lib/testing/apm-install-at-boot.nix {
    inherit pkgs testing;
    mkSystem = mkFixtureSystem;
  };
  selinuxBaseCheck = import ../lib/testing/selinux-base.nix {
    inherit pkgs lib testing;
    mkSystem = mkFixtureSystem;
  };
  homesEnabledCheck = import ../lib/testing/homes.nix {
    inherit lib pkgs testing;
    mkSystem = mkFixtureSystem;
  };
  sandboxLifecycleTest = import ./vm/sandbox-lifecycle.nix {
    inherit lib pkgs testing;
    mkSystem = mkFixtureSystem;
  };
  sandboxNetworkTest = import ./vm/sandbox-network.nix {
    inherit lib pkgs testing;
    mkSystem = mkFixtureSystem;
  };
  sandboxStoreTest = import ./vm/sandbox-store.nix {
    inherit lib pkgs testing;
    mkSystem = mkFixtureSystem;
  };
  sandboxFeaturesTest = import ./vm/sandbox-features.nix {
    inherit lib pkgs testing;
    mkSystem = mkFixtureSystem;
  };
  terraneSystemdStackCheck = import ./vm/terrane-systemd-stack.nix {
    inherit lib pkgs testing;
    mkSystem = mkFixtureSystem;
  };
  sandboxTerraneTest = import ./vm/sandbox-terrane.nix {
    inherit lib pkgs testing;
    mkSystem = mkFixtureSystem;
  };
  sandboxNestedBuildTest = import ./vm/sandbox-nested-build.nix {
    inherit lib pkgs testing;
    mkSystem = mkFixtureSystem;
  };

  # Stdenv cross-cutting integration check.
  stdenvChecks = {
    cross-cutting-c-pipeline = testing.mkVMTest {
      name = "cross-cutting-c-pipeline";
      rootfsDeps = [pkgs.binutils];
      testScript = ''
        cat > /tmp/pipeline.c << 'EOF'
        #include <stdio.h>
        int add(int a, int b) { return a + b; }
        int main(void) {
            int result = add(3, 4);
            printf("3 + 4 = %d\n", result);
            if (result != 7) return 1;
            return 0;
        }
        EOF

        echo "==> Stage 1: Preprocessing (gcc -E)"
        gcc -E /tmp/pipeline.c -o /tmp/pipeline.i

        echo "==> Stage 2: Compile to assembly (gcc -S)"
        gcc -S /tmp/pipeline.i -o /tmp/pipeline.s

        echo "==> Stage 3: Assemble to object (gcc -c)"
        gcc -c /tmp/pipeline.s -o /tmp/pipeline.o

        echo "==> Stage 4: Link to binary"
        gcc /tmp/pipeline.o -o /tmp/pipeline

        echo "==> Stage 5: Run the binary"
        /tmp/pipeline
        echo "C compilation pipeline: PASS"
      '';
    };
  };

  # Fleet tests (multi-VM, inherently span multiple systems).
  fleetHarness = import ../lib/testing/fleet.nix {inherit pkgs lib;};

  discoverFleetTests = let
    fleetSpec = import ../lib/testing/fleet-spec.nix {inherit lib pkgs;};

    entries = builtins.readDir ./fleet;
    # TODO: Temporarily omit hub-hybrid and hub-hybrid-postgres from checks.fleet
    # auto-discovery until the Direct External S3 fleet qualification harness is stabilized.
    excludedFleetFiles = [
      "hub-hybrid.nix"
      "hub-hybrid-postgres.nix"
    ];
    fleetFiles = builtins.filter (
      n:
        entries.${n}
        == "regular"
        && builtins.match ".*\\.nix" n != null
        && builtins.substring 0 1 n != "_"
        && !(builtins.elem n excludedFleetFiles)
    ) (builtins.attrNames entries);

    loadSpec = filename: let
      specModule = import (./fleet + "/${filename}");
      availableArgs = {
        inherit lib pkgs mkAbilityQualificationProjection;
        mkSystem = mkFixtureSystem;
        inherit (testing) dataUrl mkDarlingFleetSpec mkDarlingFleetSuite;
        systems = discoverSystems;
        # Fleet checks consume the exact local-platform production subject and
        # unsigned signing inputs without importing flake self recursively.
        containerPublicationInputs =
          if containerPublicationInputsOverride != null
          then containerPublicationInputsOverride
          else containerImages.aos.publicationInputs;
      };
      raw = specModule (
        lib.filterAttrs (name: _: builtins.hasAttr name (builtins.functionArgs specModule))
        availableArgs
      );
      eval = lib.evalModules {
        modules = [
          {options.spec = lib.mkOption {type = fleetSpec.fleetSpecType;};}
          {config.spec = raw;}
        ];
      };
    in
      eval.config.spec;
  in
    builtins.listToAttrs (
      map (filename: {
        name = lib.removeSuffix ".nix" filename;
        value = fleetHarness.mkFleetTest (loadSpec filename);
      })
      fleetFiles
    );

  crucibleChecksBase = import ./crucible {
    inherit pkgs lib mkSystem testing;
  };
  crucibleFleetChecks = import ./crucible/_fleet-checks.nix {
    inherit pkgs lib crucibleChecks;
  };
  crucibleReferenceIntegrity = import ./crucible/reference-integrity.nix {
    inherit pkgs lib;
    crucibleChecks = crucibleChecksBase;
    fleetChecks = crucibleFleetChecks;
  };
  crucibleChecks =
    crucibleChecksBase
    // {
      referenceIntegrity = crucibleReferenceIntegrity;
    };

  kotlinBootstrapArgs = {
    inherit (buildPackages) mkDerivation;
    inherit (lib) fetchgit fetchurl;
    inherit buildPackages;
  };
in rec {
  vm-artifact-reuse = import ./build/vm-artifact-headless.nix {inherit pkgs lib;};

  bootstrap = {
    kotlin-java = import ../pkgs/toolchain/_kotlin-bootstrap-2011.nix kotlinBootstrapArgs;
    kotlin-november = import ../pkgs/toolchain/_kotlin-bootstrap-november-2013.nix kotlinBootstrapArgs;
    kotlin-stdlib-december = import ../pkgs/toolchain/_kotlin-stdlib-december-2013.nix kotlinBootstrapArgs;
    kotlin-december = import ../pkgs/toolchain/_kotlin-bootstrap-december-2013.nix kotlinBootstrapArgs;
    kotlin-stdlib-january = import ../pkgs/toolchain/_kotlin-stdlib-january-2014.nix kotlinBootstrapArgs;
    kotlin-february = import ../pkgs/toolchain/_kotlin-bootstrap-february-2014.nix kotlinBootstrapArgs;
    kotlin-stdlib-february = import ../pkgs/toolchain/_kotlin-stdlib-february-2014.nix kotlinBootstrapArgs;
  };

  image-matrix = testing.mkImageMatrix {
    systems = discoverSystems;
    sourceIdentity = toString pkgs.aos.passthru.integrationSource;
    evalCheck = image-cross-platform;
  };

  image-cross-platform = mkAggregateCheck {
    pname = "aos-image-cross-platform-check";
    extraCheck = ": ${builtins.toString (import ../lib/testing/image-platform.nix)}";
  };

  image-assertions = import ../lib/testing/image-assertions.nix {inherit pkgs lib;};

  qualification = import ./qualification {
    inherit pkgs lib build fleet container nativeAdapterMatrix nativeOperationSpec;
    inherit releaseQualificationScenarios releaseQualificationCaseScenarios;
  };

  rust = {
    cargo-artifacts = import ./cargo-artifacts {inherit pkgs;};
    aos = pkgs.aos.passthru.tests;
    aos-test-targets = pkgs.aos.passthru.testTargets;
    systemd-native-unit-parser = import ./abilities/systemd-native-unit-parser.nix {inherit pkgs;};
    crucible-controller = pkgs.crucible-controller;
    crucible-qemu-plugin = pkgs.crucible-qemu-plugin;
    crucible-guest = pkgs.crucible-guest;
  };

  advisories = import ./advisory-gate {inherit pkgs;};

  # Lean models: proofs, the axiom audit, and executable conformance vectors.
  formal = import ./formal {inherit pkgs;};

  # Pure ability suites evaluate focused module fixed points. Full image
  # construction belongs to the build and qualification checks.
  ability-suites = import ./abilities {inherit pkgs lib;};
  effects = import ./effects {inherit pkgs;};
  abilities = mkAggregateCheck {
    pname = "aos-ability-checks";
    buildDeps = builtins.attrValues ability-suites;
  };

  package-maintenance = import ./packages/maintenance.nix {inherit pkgs lib;};

  # The flake exports `downstreamLib` as `lib.<system>` and `pkgs` as
  # `legacyPackages.<system>`; the checks receive the same values in that shape
  # without evaluating the flake.
  downstream = import ./downstream {
    inherit pkgs lib;
    system = hostPlatform.system;
    aos = {
      lib.${hostPlatform.system} = downstreamLib;
      legacyPackages.${hostPlatform.system} = pkgs;
    };
    # The flake's outputs cover every system, so only the coordinator's native
    # evaluation checks them; a cross copy would repeat the work.
    flakeOutputs =
      if isCrossBuild
      then null
      else (import ../flake.nix).outputs {};
  };

  # The core remains a quick authoring gate. The public eval aggregate below
  # also reaches native policy, provider, stage, and provenance coverage.
  eval-core = mkAggregateCheck {
    pname = "aos-eval-core-checks";
    buildDeps = [
      ability-suites.authoring
      image-assertions
      package-maintenance
    ];
  };

  eval-suites = {
    core = eval-core;
    # Design decisions live in docs/engineering/; the retired RFC series must
    # not return as a directory, a path, or a record citation.
    design-record-references = import ./docs/design-record-references.nix {inherit pkgs lib;};
    # Relative markdown links, heading anchors, and literal repo paths in docs
    # must resolve in the checked-in tree.
    links-and-paths = import ./docs/links-and-paths.nix {inherit pkgs lib;};
    abilities-package-services = ability-suites.package-services;
    abilities-provider-realization = ability-suites.provider-realization;
    abilities-native-resources = ability-suites.native-resources;
    abilities-system-selection = ability-suites.system-selection;
    abilities-system-packages = ability-suites.system-packages;
    effects = effects;
    baseline-policy = import ./abilities/baseline-policy.nix {inherit pkgs lib;};
    downstream-api = downstream.api-docs;
    downstream-fixture = downstream.fixture-eval;
    downstream-toolchain-release = downstream.toolchain-release;
    downstream-toolchain-cache-check = downstream.toolchain-cache-check;
    config-provenance = configProvenanceChecks.suites;
    rendered-evaluation = builtins.removeAttrs renderedEvalSuites ["rendered-system"];
    system-images = import ../lib/testing/system-image-evaluation.nix {
      inherit pkgs lib;
      systems = discoverSystems;
    };
  };

  eval = mkAggregateCheck {
    pname = "aos-native-evaluation-checks";
    # Collect leaf suites, stopping at derivations; aliases cannot introduce
    # recursion or schedule the same check more than once.
    buildDeps = lib.uniqueBy (check: check.drvPath) (
      lib.collect (value: builtins.isAttrs value && lib.isDerivation value) eval-suites
    );
  };

  build = let
    toolchain-boundaries = import ./build/toolchain-boundaries.nix {
      pkgs = buildPackages;
      inherit buildPlatform;
      # Linux qualification includes its architecture-transition tiers.
      # Darwin uses the native build ladder and a separate hosted toolchain.
      hostPlatform =
        if hostPlatform.isLinux
        then hostPlatform
        else buildPlatform;
    };
    native-sandbox-boundary = import ./build/native-sandbox-boundary.nix {
      pkgs = buildPackages;
    };
    aos-dev-cli = import ./build/aos-dev-cli.nix {inherit pkgs;};
    bazel = import ./build/bazel.nix {
      pkgs = buildPackages;
      crossAarch64Pkgs =
        if crossSystem == null && buildPlatform.system == "x86_64-linux"
        then
          (import ./.. {
            inherit system;
            crossSystem = "aarch64-linux";
          })
          .pkgs
        else null;
      inherit sharedBazelCacheDir;
    };
    aos-cloud-vm = import ./build/aos-cloud-vm.nix {inherit pkgs;};
    accache = import ./build/accache.nix {
      inherit lib;
      pkgs = buildPackages;
    };
    vm-artifacts = import ./build/vm-artifacts.nix {inherit pkgs lib;};
    image-reproducibility = import ./build/image-reproducibility.nix {inherit pkgs lib;};
    aos-dev-cache-identity = import ./build/aos-dev-cache-identity.nix {
      inherit pkgs system crossSystem;
    };
    bazel-local-backend = import ./build/bazel-local-backend.nix {
      inherit pkgs lib system crossSystem;
    };
    bootstrap-seed =
      if buildPlatform.isLinux && buildPlatform.isx86_64
      then import ./build/bootstrap-seed.nix {pkgs = buildPackages;}
      else null;
    artifact-consumption =
      if hostPlatform.isLinux && hostPlatform.is64bit
      then import ./build/artifact-consumption.nix {inherit pkgs lib;}
      else null;
    critical-pkgs = import ./build/critical-pkgs.nix {inherit pkgs lib;};
    cross-platform-foundation = import ./build/cross-platform-foundation.nix {
      pkgs = buildPackages;
    };
    darwin-cross-smoke = import ./build/darwin-cross-smoke.nix {
      pkgs = buildPackages;
    };
    darwin-language-toolchains = import ./build/darwin-language-toolchains.nix {
      pkgs = buildPackages;
    };
    darwin-interpreters = import ./build/darwin-interpreters.nix {
      pkgs = buildPackages;
    };
    darwin-package-matrix = import ./build/darwin-package-matrix.nix {
      pkgs = buildPackages;
    };
    gcc-config-shell = import ./build/mk-gcc-config-shell.nix {inherit pkgs lib;};
    hardening-probe = import ./build/hardening-probe.nix {inherit pkgs lib;};
    kernel-config = import ./build/kernel-config.nix {inherit pkgs lib;};
    rootfs-kernel-modules = import ./build/rootfs-kernel-modules.nix {inherit pkgs lib;};
    python-bytecode = import ./build/python-bytecode.nix {pkgs = buildPackages;};
    linux-cross-smoke = import ./build/linux-cross-smoke.nix {
      pkgs = buildPackages;
    };
    linux-hosted-toolchain = import ./build/linux-hosted-toolchain.nix {
      pkgs = buildPackages;
    };
    linux-hosted-llvm = builtins.listToAttrs (map (version: {
      name = "llvm-${version}";
      value = import ./build/linux-hosted-toolchain.nix {
        pkgs = buildPackages;
        llvmVersion = version;
      };
    }) ["17" "18" "19" "20" "21" "22"]);
    linux-hosted-rust = builtins.listToAttrs (map (name: {
      inherit name;
      value = import ./build/linux-hosted-toolchain.nix {
        pkgs = buildPackages;
        rustPackage = name;
      };
    }) ["rust-1_74" "rust"]);
    linux-workerd = import ./build/linux-workerd.nix {
      pkgs = buildPackages;
    };
    hub-authority-issuer = import ./build/hub-authority-issuer.nix {
      pkgs = buildPackages;
    };
    package-platform-support = import ./build/package-platform-support.nix {
      pkgs = buildPackages;
    };
    package-platform-declarations = import ./build/package-platform-declarations.nix {
      pkgs = buildPackages;
    };
    release-inventory-boundary = import ./build/release-inventory-boundary.nix {
      inherit pkgs;
      platform = pkgs.stdenv.hostPlatform.system;
      releasePackageInventory = pkgs.platformSupport.releaseInventory pkgs.allPackageNames;
    };
    runtime-python-outputs = import ./build/runtime-python-outputs.nix {
      pkgs = buildPackages;
    };
    propagated-dependency-closure = import ./build/propagated-dependency-closure.nix {
      pkgs = buildPackages;
    };
    structured-attrs-export = import ./build/structured-attrs-export.nix {
      pkgs = buildPackages;
    };
    external-image-assembly = import ./build/external-image-assembly.nix {
      inherit pkgs lib;
      mkSystem = mkFixtureSystem;
    };
    initrd-module-hardlinks = import ./build/initrd-module-hardlinks.nix {inherit pkgs lib;};
    esp-population = import ./build/esp-population.nix {inherit pkgs;};
    initrd-stage-contract = import ./build/initrd-stage-contract.nix {
      inherit pkgs lib;
      mkSystem = mkFixtureSystem;
    };
    native-stage-replay = let
      replayChecks = import ./build/native-stage-replay.nix {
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
      replayChecks = import ./build/native-profile-replay.nix {
        inherit lib;
        system = serverSystem;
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
    native-module-roots = import ./build/native-module-roots.nix {
      inherit pkgs;
      system = serverSystem;
    };
    systemd-verity = import ./abilities/systemd-verity.nix {inherit pkgs lib;};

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
        rootfs-kernel-modules
        linux-cross-smoke
        linux-hosted-toolchain
        linux-hosted-llvm
        linux-hosted-rust
        linux-workerd
        hub-authority-issuer
        package-platform-declarations
        package-platform-support
        propagated-dependency-closure
        release-inventory-boundary
        runtime-python-outputs
        structured-attrs-export
        systemd-verity
        golden-image-budgets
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
            hub-authority-issuer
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
          ++ builtins.attrValues system-structure-variants;
        extraCheck = ''
          # Retain the cross-built AArch64 smoke output without treating it as
          # an executable build tool for this x86_64 aggregate.
          test -e ${linux-cross-smoke}
        '';
      };
    }
    // lib.optionalAttrs (bootstrap-seed != null) {inherit bootstrap-seed;};

  tla = import ../lib/testing/tla.nix {inherit pkgs lib;};
  trivial-builders = import ../lib/testing/trivial-builders.nix {inherit pkgs lib;};
  module-args = import ../lib/testing/module-args.nix {inherit pkgs lib;};
  module-enforcement = import ../lib/testing/module-enforcement.nix {inherit pkgs lib;};
  package-documentation = import ./packages/documentation.nix {
    inherit pkgs lib;
    system = serverSystem;
  };
  native-projection-input = import ./build/native-projection-input.nix {inherit pkgs lib;};
  image-metadata = import ./effects/image-metadata.nix {inherit pkgs;};
  boot-configuration = import ../lib/testing/boot-configuration.nix {
    inherit pkgs lib;
    mkSystem = mkFixtureSystem;
  };
  config-eval = import ../lib/testing/config-eval.nix {
    inherit pkgs lib;
    mkSystem = mkFixtureSystem;
  };
  config-manifest = import ../lib/testing/config-manifest.nix {
    inherit pkgs lib;
    system = discoverSystems.server;
  };
  config-provenance = configProvenanceChecks.all;
  nginx-config = import ./packages/nginx-config.nix {
    inherit pkgs lib;
    mkSystem = mkFixtureSystem;
    serverModule = ../systems/server.nix;
  };
  registry-hub = import ./packages/registry-hub.nix {
    inherit pkgs lib;
    mkSystem = mkFixtureSystem;
    serverModule = ../systems/server.nix;
  };
  config-source-gc = import ../lib/testing/config-source-gc.nix {inherit pkgs lib;};

  container = rec {
    phase0 = import ./containers/phase0.nix {
      inherit pkgs lib;
      bakedRoots = discoverSystems.server.config.aos.containers.definitions.aos.packageRoots;
    };
    eval = import ./containers/eval.nix {
      inherit pkgs lib;
      mkSystem = mkFixtureSystem;
      serverModule = ../systems/server.nix;
      experimentalModule = ../systems/aos-experimental.nix;
      aosSystem = hostPlatform.system;
    };
    oci-builders = import ./containers/oci-builders.nix {inherit pkgs lib;};
    evidence-platforms = import ./containers/evidence-platforms.nix {inherit pkgs;};
    evidence = import ./containers/evidence.nix {
      inherit pkgs lib;
      inherit (containerImages.aos.checks) evidence evidenceRepeat;
      image = containerImages.aos.ociIndex;
    };
    runtime = import ./containers/runtime.nix {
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
    shell = import ./containers/shell.nix {inherit pkgs lib;};
    production-reproducibility = containerImages.aos.checks.reproducibility;
    all = import ./containers/default.nix {
      inherit pkgs;
      checks = [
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
    };
  };

  config-materialize = import ../lib/testing/config-materialize.nix {
    inherit pkgs lib;
    mkSystem = mkFixtureSystem;
  };

  # Complete non-KVM on-host configuration gate.
  runtime-config-all = mkAggregateCheck {
    pname = "runtime-config-all";
    buildDeps =
      [
        pkgs.aos
        config-eval
        boot-configuration
        config-manifest
        config-materialize
        eval
        module-args
        module-enforcement
        package-documentation
        registry-hub
        nginx-config
        integration.envoy-ability-module-contract
        integration.cloudcore-config
        integration.conntrack-tools-config
        integration.containerd-config-module-contract
        integration.edgecore-config
        integration.etcd-ability-module-contract
        integration.garage-config-module-contract
        integration.krb5-config
        integration.mariadb-config-module-contract
        integration.openldap-config
        integration.postgresql-ability-module-contract
        integration.rsync-config
        config-source-gc
        config-provenance
        system-structure
        systemd-credentials
        systemd-generate
        systemd-lib
        systemd-verity
      ]
      ++ builtins.attrValues lint;
  };

  darling-harness = import ../lib/testing/darling-check.nix {inherit pkgs lib;};
  fleet-spec = import ../lib/testing/fleet-spec-check.nix {inherit pkgs lib;};
  systemd-lib = import ./abilities/systemd-lib.nix {inherit pkgs lib;};
  systemd-generate = import ./abilities/systemd-generate.nix {inherit pkgs lib;};
  crucible = crucibleChecks;

  system-structure-variants = lib.mapAttrs (variant: sys:
    import ../lib/testing/system-structure.nix {
      inherit pkgs lib variant;
      system = sys;
    })
  discoverSystems;

  system-structure = mkAggregateCheck {
    pname = "aos-system-structure-all";
    buildDeps = builtins.attrValues system-structure-variants;
  };

  systemd-credentials = import ./abilities/systemd-credentials.nix {inherit pkgs lib;};
  systemd-verity = build.systemd-verity;
  selinux-base = selinuxBaseCheck;
  apm-install-at-boot = apmInstallAtBootCheck;
  lint = import ./packages/lint.nix {inherit pkgs lib;};

  # Module-level VM checks (from server system, for backwards compat).
  vm =
    serverVmSystem.config.system.build.checks
    // {
      apm = apmTests;
      hub-native-operations = hubNativeOperationsTest;
      native-configuration-lower = import ./vm/configuration-lower.nix {inherit pkgs testing;};
      hub-settings = hubSettingsTest;
      apm-install-at-boot = apmInstallAtBootCheck;
      homes-enabled = homesEnabledCheck;
      sandbox-lifecycle = sandboxLifecycleTest;
      sandbox-network = sandboxNetworkTest;
      sandbox-store = sandboxStoreTest;
      sandbox-features = sandboxFeaturesTest;
      sandbox-terrane = sandboxTerraneTest;
      sandbox-nested-build = sandboxNestedBuildTest;
      terrane-kernel-primitives = import ./vm/terrane-kernel-primitives.nix {inherit pkgs testing;};
      terrane-end-to-end-services = import ./vm/terrane-end-to-end-services.nix {inherit pkgs testing;};
      terrane-systemd-stack = terraneSystemdStackCheck;
      selinux-base = selinuxBaseCheck;
    };

  integration = packageChecks // stdenvChecks;

  fleet = let
    base = discoverFleetTests // crucibleFleetChecks;
    runtimeConfigNames = [
      "ability-native-power-loss"
      "apm-desired-sequencing"
      "apm-sysroot-lock"
      "apm-system-upgrade"
      "config-degraded-boot"
      "config-generation-gc-roots"
      "config-image-generation-axes"
      "config-secret-reference"
      "install-from-image"
      "k3s-combined-worker"
      "k3s-control-plane-worker"
      "kubelet-runtime-config"
      "measured-boot"
      "on-host-config-eval"
      "package-attestation-quote"
      "provisioning-boot"
      "runtime-config-role"
      "runtime-module-composition"
      "system-image-rollback"
    ];
    runtimeConfigFleet = builtins.map (name: base.${name}) runtimeConfigNames;
  in
    base
    // {
      # Keep the first Darling gate stable for callers while the canonical
      # suite expands runtime coverage. Both attrs point to one KVM build.
      darling-darwin-c-smoke = base.darling-x86-runtime-smoke;
      runtime-config-all = mkAggregateCheck {
        pname = "runtime-config-fleet-all";
        buildDeps = runtimeConfigFleet;
      };
    };
}
