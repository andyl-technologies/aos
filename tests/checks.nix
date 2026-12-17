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
  testingHelpers = import ../lib/testing/helpers.nix;

  # Build a lightweight marker derivation that aggregates check dependencies
  # under a single buildable target.
  mkAggregateCheck = testingHelpers.mkPassCheck pkgs;

  prefixAttrs = prefix: attrs:
    builtins.listToAttrs (
      map (name: {
        name = "${prefix}-${name}";
        value = attrs.${name};
      }) (builtins.attrNames attrs)
    );

  renderedEvalSuites = import ../lib/testing/eval.nix {
    inherit pkgs lib;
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

  mkFixtureVmCheck = path:
    import path {
      inherit lib pkgs testing;
      mkSystem = mkFixtureSystem;
    };

  stdenvChecks = import ./build/_stdenv-checks.nix {inherit pkgs testing;};

  # Fleet tests (multi-VM, inherently span multiple systems).
  fleetHarness = import ../lib/testing/fleet.nix {inherit pkgs lib;};

  discoverFleetTests = let
    fleetSpec = import ../lib/testing/fleet-spec.nix {inherit lib pkgs;};

    entries = builtins.readDir ./fleet;
    fleetFiles = builtins.filter (
      n:
        entries.${n}
        == "regular"
        && builtins.match ".*\\.nix" n != null
        && builtins.substring 0 1 n != "_"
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
  formal = import ./formal {
    inherit pkgs;
    crucibleConformance = build.bazel.crucible-formal-conformance;
  };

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

  build = import ./build {
    inherit
      lib
      pkgs
      buildPackages
      system
      crossSystem
      buildPlatform
      hostPlatform
      sharedBazelCacheDir
      mkFixtureSystem
      serverSystem
      discoverSystems
      mkAggregateCheck
      renderedEvalSuites
      configProvenanceChecks
      config-eval
      config-materialize
      boot-configuration
      native-projection-input
      image-metadata
      darling-harness
      config-manifest
      system-structure-variants
      ;
  };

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

  container = import ./containers {
    inherit pkgs lib discoverSystems mkFixtureSystem hostPlatform containerImages;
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
  selinux-base = mkFixtureVmCheck ../lib/testing/selinux-base.nix;
  apm-install-at-boot = import ../lib/testing/apm-install-at-boot.nix {
    inherit pkgs testing;
    mkSystem = mkFixtureSystem;
  };
  lint = import ./packages/lint.nix {inherit pkgs lib;};

  # Module-level VM checks (from server system, for backwards compat).
  vm =
    serverVmSystem.config.system.build.checks
    // {
      apm = import ./vm/apm {inherit testing pkgs;};
      hub-native-operations = import ./vm/hub-native-operations.nix {inherit testing pkgs;};
      native-configuration-lower = import ./vm/configuration-lower.nix {inherit pkgs testing;};
      hub-settings = import ./vm/hub-settings.nix {inherit testing pkgs;};
      inherit apm-install-at-boot selinux-base;
      homes-enabled = mkFixtureVmCheck ../lib/testing/homes.nix;
      sandbox-lifecycle = mkFixtureVmCheck ./vm/sandbox-lifecycle.nix;
      sandbox-network = mkFixtureVmCheck ./vm/sandbox-network.nix;
      sandbox-store = mkFixtureVmCheck ./vm/sandbox-store.nix;
      sandbox-features = mkFixtureVmCheck ./vm/sandbox-features.nix;
      sandbox-terrane = mkFixtureVmCheck ./vm/sandbox-terrane.nix;
      sandbox-nested-build = mkFixtureVmCheck ./vm/sandbox-nested-build.nix;
      sandbox-net-proxy = mkFixtureVmCheck ./vm/sandbox-net-proxy.nix;
      sandbox-reapi-terrane = mkFixtureVmCheck ./vm/sandbox-reapi-terrane.nix;
      terrane-kernel-primitives = import ./vm/terrane-kernel-primitives.nix {inherit pkgs testing;};
      terrane-end-to-end-services = import ./vm/terrane-end-to-end-services.nix {inherit pkgs testing;};
      terrane-systemd-stack = mkFixtureVmCheck ./vm/terrane-systemd-stack.nix;
      terrane-ci-scale = mkFixtureVmCheck ./vm/terrane-ci-scale.nix;
      terrane-stock-clients = import ./vm/terrane-stock-clients.nix {inherit pkgs testing;};
      terrane-retention-gc-chaos = import ./vm/terrane-retention-gc-chaos.nix {inherit pkgs testing;};
      terrane-ha-resilience = import ./vm/terrane-ha-resilience.nix {inherit pkgs testing;};
      terrane-host-cache-soak = import ./vm/terrane-host-cache-soak.nix {inherit pkgs testing;};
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
