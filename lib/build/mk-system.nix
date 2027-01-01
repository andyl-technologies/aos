##! lib/build/mk-system.nix — System evaluation constructors and golden-image auto-discovery.
{
  lib,
  pkgs,
  modules,
  releaseVersion ? null,
}: let
  # Build a system from a system definition module (or list of modules).
  #
  # Accepts three calling conventions:
  #   mkSystem ./path.nix                              — single module path
  #   mkSystem [ ./a.nix ./b.nix ]                     — list of modules
  #   mkSystem { modules = [...]; specialArgs = {}; }  — full attrset
  #
  # Exported image outputs require source-backed module paths because the
  # in-image evaluator must replay the exact same module graph.
  mkSystemState = {allowInlineModules ? false}: args: let
    moduleList =
      if builtins.isList args
      then args
      else if builtins.isAttrs args && args ? modules
      then args.modules
      else [args];
    specialArgs =
      if builtins.isAttrs args && args ? specialArgs
      then args.specialArgs
      else {};
    # A caller-provided package set binds the exact retained artifacts used by
    # both image construction and the native deployment descriptors.
    effectivePkgs = specialArgs.pkgs or pkgs;
    systemName =
      if builtins.isAttrs args && args ? systemName
      then args.systemName
      else "system";
    effectiveReleaseVersion =
      if builtins.isAttrs args && args ? specialArgs && args.specialArgs ? releaseVersion
      then args.specialArgs.releaseVersion
      else releaseVersion;
    moduleSpecialArgs =
      specialArgs
      // {
        inherit systemName;
        releaseVersion = effectiveReleaseVersion;
      };
    operatorModules =
      if builtins.isAttrs args && args ? operatorModules
      then args.operatorModules
      else [];
    runtimeModules =
      if builtins.isAttrs args && args ? runtimeModules
      then args.runtimeModules
      else [];
    packageModules =
      if builtins.isAttrs args && args ? packageModules
      then args.packageModules
      else [];
    inlineSystemModules = builtins.filter (module: !builtins.isPath module) moduleList;
    systemModules =
      if inlineSystemModules == []
      then moduleList
      else if allowInlineModules
      then builtins.filter builtins.isPath moduleList
      else
        throw
        "mkSystem: image assembly requires every system module to be a source path; received ${toString (builtins.length inlineSystemModules)} inline module(s)";

    # Resolve the static package selection before admitting package modules.
    # This pass chooses the module set only; the final evaluation below remains
    # the sole authoritative configuration fixed point.
    selectionEvaluation = lib.evalModules {
      modules =
        modules
        ++ builtins.seq systemModules moduleList
        ++ [
          {
            aos.activation.stages.initrd.configurationBuilders = [
              (stage: {
                # Early provisioning projects storage policy from the original
                # host sources. Host payload admission belongs to host activation.
                packages =
                  lib.optional (builtins.any (record: record.name == "aos-storage-provisioning-provider") (lib.packageModules.closure stage.packages))
                  (import ../../pkgs/boot/_aos-host-evaluation-input/build.nix {
                    pkgs = effectivePkgs;
                    evaluationInput = hostProjectionInput;
                  });
                configuration = [];
              })
            ];
          }
        ];
      inherit pkgs lib operatorModules runtimeModules packageModules;
      specialArgs = moduleSpecialArgs;
    };

    hostProjectionInput = lib.build.evaluationInput (
      abilityEvaluation.hostStageSpecialArgs.evaluationInput.nativeEvaluationInputs
      // {
        inherit lib;
        pkgs = effectivePkgs;
        system = effectivePkgs.stdenv.hostPlatform.system;
        retainPayloads = false;
      }
    );

    evaluationInputFor = stage: {
      evaluationInput = lib.build.evaluationInput {
        inherit lib;
        pkgs = effectivePkgs;
        system = effectivePkgs.stdenv.hostPlatform.system;
        inherit (stage) packages packageArtifacts scope configuration runtimeConfiguration supplementalInputs osRelease;
      };
    };

    abilityEvaluation = import ./evaluate-stages.nix {
      stageSpecialArgsFor = evaluationInputFor;
      inherit
        lib
        pkgs
        modules
        moduleList
        selectionEvaluation
        packageModules
        operatorModules
        runtimeModules
        moduleSpecialArgs
        systemName
        ;
    };

    inherit
      (abilityEvaluation)
      hostPackages
      hostPackageArtifacts
      hostStageSpecialArgs
      initrdStageSpecialArgs
      initrdPackages
      initrdPackageArtifacts
      finalPackageModules
      hostConfigurationSources
      initrdConfigurationSources
      hostScope
      initrdPackageModules
      initrdAbilityEvaluation
      ;

    finalHostEvaluation = lib.evalModules {
      modules =
        modules
        ++ moduleList
        ++ [
          {
            aos.activation.scope = hostScope;
          }
        ];
      inherit pkgs lib runtimeModules;
      operatorModules = operatorModules ++ hostConfigurationSources;
      packageModules = finalPackageModules;
      specialArgs =
        moduleSpecialArgs
        // hostStageSpecialArgs
        // {
          initrdEvaluationInput = initrdStageSpecialArgs.evaluationInput;
          packageModulesAvailable = true;
          inherit hostConfigurationSources initrdConfigurationSources;
          inherit hostPackages hostPackageArtifacts initrdPackages initrdPackageArtifacts initrdPackageModules initrdAbilityEvaluation;
          hostPackageModules = finalPackageModules;
        };
    };
  in {
    qualificationProjection = abilityEvaluation.qualificationProjection;
    system =
      finalHostEvaluation
      // {
        qualificationProjection = abilityEvaluation.qualificationProjection;
        # Extensions are ephemeral evaluation overlays. Rebuild every
        # resolver stage while allowing the caller's inline module values.
        extendModules = extension: let
          extraModules = extension.modules or [];
        in
          (mkSystemState {allowInlineModules = true;} (
            {
              modules = moduleList ++ extraModules;
              inherit
                specialArgs
                operatorModules
                runtimeModules
                packageModules
                systemName
                ;
            }
            // builtins.removeAttrs extension ["modules"]
          ))
          .system;
      };
  };

  mkSystem = args: (mkSystemState {} args).system;

  # Repository fixtures may layer ephemeral values that are never accepted as
  # deployable configuration sources. Replay tests use source-backed modules.
  mkFixtureSystem = args:
    (mkSystemState {allowInlineModules = true;} args).system;

  # Package integration checks inspect provider-neutral declarations through
  # the current manager provider without pulling in a complete image payload.
  mkPackageFixtureSystem = args:
    mkFixtureSystem (
      args
      // {
        modules =
          [
            ../../systems/_ability-providers.nix
            ../../systems/_artifact-backend.nix
            ../../systems/_kernel.nix
            ../../systems/_system-manager.nix
          ]
          ++ (args.modules or []);
      }
    );

  mkAbilityQualificationProjection = args:
    (mkSystemState {} args).qualificationProjection;

  # The default system used for eval/build checks and package integration tests.
  serverSystemState = mkSystemState {} {
    modules = [../../systems/server.nix];
    systemName = "server";
  };
  serverSystem = serverSystemState.system;

  # Auto-discover system definitions from ../../systems/*.nix
  discoverSystems = let
    entries = builtins.readDir ../../systems;
    nixFiles = builtins.filter (
      name:
        entries.${name}
        == "regular"
        && builtins.match ".*\\.nix" name != null
        && builtins.substring 0 1 name != "_"
    ) (builtins.attrNames entries);
  in
    builtins.listToAttrs (
      map (name: let
        systemName = lib.removeSuffix ".nix" name;
      in {
        name = systemName;
        value = let
          variant = ../../systems + "/${name}";
          evaluated =
            if systemName == "server"
            then serverSystem
            else
              mkSystem {
                modules = [variant];
                inherit systemName;
              };
        in {
          config = evaluated.config;
          options = evaluated.options;
          inherit (evaluated) extendModules;
          # Installer media for writing to a USB stick; pass hostConfiguration
          # to place a host.nix on its AOS-META partition.
          installerMedia = {hostConfiguration ? null}:
            lib.build.installerMedia {
              system = evaluated;
              inherit hostConfiguration;
            };
          build = {
            toplevel = evaluated.config.system.build.toplevel;
            kernel = evaluated.config.system.build.kernel;
            initrd = evaluated.config.system.build.initrd;
            image = evaluated.config.system.build.image;
            # Null unless the variant defers signing to the release finalizer.
            unsignedImageAssembly = evaluated.config.system.build.unsignedImageAssembly;
            containers = evaluated.config.system.build.containers;
            defaultContainer = evaluated.config.system.build.defaultContainer;
          };
          # VM test derivations produced inside the module system by
          # modules/base/checks.nix.
          checks = evaluated.config.system.build.checks;
        };
      })
      nixFiles
    );
in {
  inherit
    mkSystemState
    mkSystem
    mkFixtureSystem
    mkPackageFixtureSystem
    mkAbilityQualificationProjection
    serverSystemState
    serverSystem
    discoverSystems
    ;
}
