##! lib/modules.nix — Module evaluation engine
##!
##! Composes the module evaluation stages from `lib/modules/`:
##!   - `options.nix`       — option constructors, markers, and declaration merging
##!   - `collection.nix`    — module loading, `_module.args` proxying, import confinement
##!   - `provenance.nix`    — resolver-controlled provenance, visibility, and ownership queries
##!   - `merge.nix`         — definition-tree collection and per-option value merging
##!   - `strict.nix`        — package authorship, runtime boundaries, strict/freeform checks
##!   - `documentation.nix` — declaration-only option schema and documentation extraction
{
  trivial,
  lists,
  attrsets,
  strings,
  types,
  evalSubmoduleForDocs ? null,
}: let
  optionsStage = import ./modules/options.nix {inherit types;};
  documentationStage = import ./modules/documentation.nix;
  collectionStage = import ./modules/collection.nix {inherit attrsets strings;};
  provenanceStage = import ./modules/provenance.nix {
    inherit lists attrsets strings;
    inherit (optionsStage) isMkIf isMkMerge isOverride isOrder;
  };
  mergeStage = import ./modules/merge.nix {
    inherit lists;
    inherit (optionsStage) isMkIf isMkMerge isOverride isNoDefault deepMerge nestByPath;
  };
  strictStage = import ./modules/strict.nix {
    inherit lists strings;
    inherit (optionsStage) isMkIf isMkMerge isOverride isOrder deepMerge submoduleParts;
    inherit (provenanceStage) ownerForProvenance;
  };

  inherit
    (optionsStage)
    isNoDefault
    mkOption
    mkIf
    mkMerge
    mkOverride
    mkDefault
    mkForce
    mkOrder
    mkBefore
    mkAfter
    mkEnableOption
    mkPackageOption
    collectOptions
    mkOptionsTree
    mergeOptionDeclarations
    mkInternalModule
    ;

  # Evaluate a list of modules, merging option declarations and config
  # definitions according to type-specific merge functions and resolver-stamped
  # provenance lanes.
  evalModules = {
    modules,
    pkgs ? {},
    lib ? {},
    extraArgs ? {},
    specialArgs ? {},
    operatorModules ? [],
    runtimeModules ? [],
    packageModules ? [],
    packageImportRoots ? {},
    enforcePackageAuthorship ? true,
    enforceRuntimeDeclarations ? true,
    checkDefinitionPaths ? [],
  }: let
    moduleLib =
      if lib == {}
      then
        trivial
        // lists
        // attrsets
        // strings
        // {
          inherit types;
          inherit
            mkOption
            mkIf
            mkMerge
            mkOverride
            mkDefault
            mkForce
            mkOrder
            mkBefore
            mkAfter
            ;
        }
      else lib;

    internalModule = mkInternalModule (extraArgs // specialArgs);

    # Stage 1: collect and evaluate modules across base, package, host, and
    # runtime provenance lanes.
    collected = collectionStage.collectEvaluationModules {
      inherit
        internalModule
        modules
        operatorModules
        runtimeModules
        packageModules
        packageImportRoots
        pkgs
        moduleLib
        extraArgs
        specialArgs
        optionsTree
        ;
      inherit (provenance) visibleConfigFor provenanceQueries;
    };

    # Stage 2: collect and merge option declarations.
    allOptionDecls = builtins.concatLists (
      builtins.map (m:
        collectOptions [] m.options m._file (m._provenance or "@base"))
      collected.evaluatedModules
    );

    declarationsByPath = builtins.groupBy (decl:
      builtins.concatStringsSep "." decl.path)
    allOptionDecls;

    optionMap = builtins.mapAttrs (_: declarations:
      builtins.foldl' mergeOptionDeclarations
      (builtins.head declarations)
      (builtins.tail declarations))
    declarationsByPath;

    # Stage 3 & 4: build the definition tree and merge config values lazily per option.
    merged = mergeStage.mergeEvaluation {
      inherit (collected) evaluatedModules;
      inherit optionMap;
      inherit (provenance) tagDefaultDependency;
    };

    optionsTree = mkOptionsTree merged.mergedOptions;

    # Stage 5: provenance markers, package visibility, and ownership queries.
    provenance = provenanceStage.mkProvenance {
      inherit allOptionDecls optionMap;
      inherit (collected) validatedPackageModules;
      inherit (merged) configForOption finalConfig;
      inherit (enforced) configWithFreeform;
    };

    # Stage 6: package authorship, runtime lane boundaries, and strict/freeform checks.
    enforced = strictStage.enforceEvaluation {
      inherit
        lib
        pkgs
        allOptionDecls
        declarationsByPath
        optionMap
        enforcePackageAuthorship
        enforceRuntimeDeclarations
        checkDefinitionPaths
        ;
      inherit (collected) evaluatedModules;
      inherit (merged) finalConfig;
    };
  in {
    config = enforced.configWithFreeform;
    _withoutProvenance = provenance.withoutProvenance;
    options = optionsTree;
    _modules = collected.evaluatedModules;
    _type = "evaluatedModules";

    extendModules = args: let
      extraModules = args.modules or [];
    in
      evalModules ({
          modules = modules ++ extraModules;
          inherit
            pkgs
            lib
            extraArgs
            specialArgs
            operatorModules
            runtimeModules
            packageModules
            packageImportRoots
            enforcePackageAuthorship
            enforceRuntimeDeclarations
            checkDefinitionPaths
            ;
        }
        // builtins.removeAttrs args ["modules"]);

    _optionDecls = documentationStage.buildOptionDecls {
      inherit optionMap isNoDefault lib evalSubmoduleForDocs;
      inherit (merged) mergedOptions;
      inherit (provenanceStage) ownerForProvenance;
    };

    assertions = enforced.configWithFreeform.assertions or [];
    warnings = enforced.configWithFreeform.warnings or [];
  };
in {
  inherit
    evalModules
    mkOption
    mkIf
    mkMerge
    mkOverride
    mkDefault
    mkForce
    mkOrder
    mkBefore
    mkAfter
    mkEnableOption
    mkPackageOption
    ;
}
