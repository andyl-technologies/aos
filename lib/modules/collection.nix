##! lib/modules/collection.nix — Module loading, argument proxying, and provenance-confined import collection.
{
  attrsets,
  strings,
}: let
  artifactLib = import ../packages/artifacts.nix {};

  # Import and evaluate a single module.
  evalModule = {
    config,
    options,
    pkgs,
    lib,
    extraArgs,
  }: mod: let
    inputFile =
      if builtins.isPath mod
      then builtins.toString mod
      else if builtins.isString mod
      then mod
      else if builtins.isAttrs mod && mod ? _file
      then mod._file
      else "<anonymous module>";

    loaded =
      if builtins.isPath mod || (builtins.isString mod && (builtins.hasContext mod || builtins.pathExists mod))
      then import mod
      else mod;

    args =
      {
        inherit config options pkgs lib;
      }
      // extraArgs;

    # `_module.args` propagation using `mapAttrs` over `functionArgs loaded`:
    # keys are statically known while values remain lazy thunks into
    # `config._module.args`, breaking the args <-> config fixed-point cycle.
    proxyArgs =
      if builtins.isFunction loaded
      then
        builtins.mapAttrs (
          name: _:
            args.${name}
            or config._module.args.${name}
        ) (
          # Do not synthesize a throwing value for an optional argument that
          # the caller did not provide: its function-pattern default must win.
          attrsets.filterAttrs (
            name: hasDefault:
              !hasDefault || builtins.hasAttr name args
          ) (builtins.functionArgs loaded)
        )
      else {};

    evaluated =
      if builtins.isFunction loaded
      then loaded (args // proxyArgs // {_file = inputFile;})
      else loaded;
    file =
      if builtins.isFunction loaded && builtins.isAttrs evaluated && evaluated ? _file
      then evaluated._file
      else inputFile;

    # Accept `freeformType` and `strict` as top-level module attributes and
    # normalize them to `config._module.{freeformType,strict}`.
    rawConfig =
      evaluated.config
      or (builtins.removeAttrs evaluated [
        "options"
        "imports"
        "require"
        "_file"
        "_type"
        "freeformType"
        "strict"
      ]);

    topLevelModuleMeta =
      (
        if evaluated ? freeformType
        then {freeformType = evaluated.freeformType;}
        else {}
      )
      // (
        if evaluated ? strict
        then {strict = evaluated.strict;}
        else {}
      );

    finalModuleConfig =
      if topLevelModuleMeta == {}
      then rawConfig
      else
        rawConfig
        // {
          _module = (rawConfig._module or {}) // topLevelModuleMeta;
        };

    result =
      if
        builtins.isAttrs evaluated
        && (
          evaluated
          ? _provenance
          || (evaluated ? config && builtins.isAttrs evaluated.config && evaluated.config ? _provenance)
        )
      then throw "Module ${file} sets reserved attribute `_provenance`; provenance is resolver-controlled"
      else {
        options = evaluated.options or {};
        config = finalModuleConfig;
        _file = file;
        imports = evaluated.imports or [];
      };
  in
    result;

  pathWithin = root: path: let
    rootString = builtins.toString root;
    pathString = builtins.toString path;
  in
    pathString == rootString || strings.hasPrefix "${rootString}/" pathString;

  confinedPackageImports = provenance: importRoot: imports:
    if importRoot == null
    then imports
    else
      builtins.map (
        imported:
          if builtins.isAttrs imported || builtins.isFunction imported
          then imported
          else if !builtins.isPath imported
          then
            throw
            "evalModules: ${provenance} import must be a module value or a path beneath its authenticated config root"
          else if
            builtins.any
            (component: component == "." || component == "..")
            (strings.splitString "/" (builtins.toString imported))
          then throw "evalModules: ${provenance} import contains a traversal component"
          else if !builtins.pathExists imported
          then throw "evalModules: ${provenance} import path '${builtins.toString imported}' does not exist"
          else if !builtins.any (root: pathWithin root imported) importRoot
          then
            throw
            "evalModules: ${provenance} import '${builtins.toString imported}' escapes authenticated config roots '${builtins.toJSON importRoot}'"
          else imported
      )
      imports;

  validArtifacts = artifacts:
    builtins.isAttrs artifacts
    && builtins.attrNames artifacts == ["dependencies" "package"]
    && builtins.isAttrs artifacts.dependencies
    && builtins.all artifactLib.valid (builtins.attrValues artifacts.dependencies ++ [artifacts.package]);

  validStoreRoot = root: let
    rootString =
      if builtins.isPath root || builtins.isString root
      then builtins.toString root
      else "";
  in
    builtins.match "/nix/store/[0-9a-z]+-[^/]+" rootString != null;

  # Import enforces existence after the authenticated source is admitted.
  # Nix 2.24 reports false from pathExists for a fetched canonical path in
  # a rooted store, even though importing its context-bearing path works.
  validStoreModule = root: module: let
    rootString = builtins.toString root;
    moduleString =
      if builtins.isPath module || builtins.isString module
      then builtins.toString module
      else "";
    components = strings.splitString "/" moduleString;
  in
    moduleString
    != ""
    && strings.hasPrefix "${rootString}/" moduleString
    && !builtins.any (component: component == "." || component == "..") components;

  collectEvaluationModules = {
    internalModule,
    modules,
    operatorModules,
    runtimeModules,
    packageModules,
    packageImportRoots,
    pkgs,
    moduleLib,
    extraArgs,
    specialArgs,
    optionsTree,
    visibleConfigFor,
    provenanceQueries,
  }: let
    # Repeated source imports share one evaluation within an identical
    # resolver context. Inline modules remain separate mergeable definitions;
    # authored `_file` values never determine source identity.
    collectModules = provenance: importRoot: artifactContext: packageIdentity: propagateToImports: mods: let
      visit = provenance: importRoot: artifactContext: packageIdentity: propagateToImports: state: mods:
        builtins.foldl' (prior: mod: let
          sourceKey =
            if builtins.isPath mod || (builtins.isString mod && (builtins.hasContext mod || builtins.pathExists mod))
            then
              builtins.hashString "sha256" (builtins.toJSON {
                source = builtins.toString mod;
                inherit provenance importRoot artifactContext packageIdentity;
              })
            else null;
          evaled =
            evalModule {
              config = visibleConfigFor provenance;
              options = optionsTree;
              pkgs =
                if artifactContext == null
                then pkgs
                else {};
              lib = moduleLib;
              extraArgs =
                extraArgs
                // specialArgs
                // {provenance = provenanceQueries;}
                // (
                  if packageIdentity == null
                  then {}
                  else
                    {
                      packageName = packageIdentity.name;
                      packageVersion = packageIdentity.version;
                    }
                    // (
                      if artifactContext == null
                      then {}
                      else {
                        package = artifactLib.value artifactContext.package;
                        dependencies = builtins.mapAttrs (_: artifactLib.value) artifactContext.dependencies;
                      }
                    )
                );
            }
            mod;
        in
          if sourceKey != null && prior.seen ? ${sourceKey}
          then prior
          else let
            admitted =
              prior
              // {
                seen =
                  prior.seen
                  // (
                    if sourceKey == null
                    then {}
                    else {${sourceKey} = true;}
                  );
              };
            imported =
              visit
              (
                if propagateToImports
                then provenance
                else if provenance == "@host" || provenance == "@host-import"
                then "@host-import"
                else if provenance == "@runtime" || provenance == "@runtime-import"
                then "@runtime-import"
                else "@base"
              )
              (
                if propagateToImports
                then importRoot
                else null
              )
              (
                if propagateToImports
                then artifactContext
                else null
              )
              (
                if propagateToImports
                then packageIdentity
                else null
              )
              propagateToImports
              admitted
              (confinedPackageImports provenance importRoot evaled.imports);
          in
            imported // {modules = imported.modules ++ [(evaled // {_provenance = provenance;})];})
        state
        mods;
    in
      (visit provenance importRoot artifactContext packageIdentity propagateToImports {
          seen = {};
          modules = [];
        }
        mods)
      .modules;

    validatedPackageModules = builtins.map (record: let
      keys =
        if builtins.isAttrs record
        then builtins.attrNames (builtins.removeAttrs record ["osVersion" "moduleRequirements" "versionRequirement"])
        else [];
      configRoot = record.configRoot or null;
      artifacts = record.artifacts or null;
    in
      if
        !(keys
          == ["module" "name"]
          || keys == ["module" "name" "version"]
          || keys == ["artifacts" "configRoot" "module" "name" "version"])
      then throw "evalModules: packageModules requires a module/name declaration or a resolved package artifact record"
      else if !builtins.isString record.name || builtins.match "[a-z0-9][a-z0-9._+-]*" record.name == null
      then throw "evalModules: invalid package provenance name"
      else if
        configRoot
        != null
        && (!validStoreRoot configRoot
          || !(validStoreModule configRoot record.module
            || (packageImportRoots ? ${builtins.unsafeDiscardStringContext (builtins.toString configRoot)} && validStoreModule packageImportRoots.${builtins.unsafeDiscardStringContext (builtins.toString configRoot)} record.module)))
      then throw "evalModules: package module is outside its resolved source artifact"
      else if artifacts != null && (!validArtifacts artifacts || artifacts.package.name != record.name || artifacts.package.version != record.version)
      then throw "evalModules: package artifact context differs from its resolved identity"
      else record // {inherit configRoot artifacts;} // {version = record.version or "0";})
    packageModules;

    importRootsFor = record: let
      physical = packageImportRoots.${builtins.unsafeDiscardStringContext (builtins.toString record.configRoot)} or null;
    in
      if record.configRoot == null
      then null
      else
        [record.configRoot]
        ++ (
          if physical == null
          then []
          else [physical]
        );

    evaluatedPackageModules = builtins.concatLists (builtins.map (record:
      collectModules "package:${record.name}" (importRootsFor record) record.artifacts {
        inherit (record) name version;
      }
      true [record.module])
    validatedPackageModules);

    # Image modules carry `@base`; operator (host.nix) modules carry `@host`.
    # Appended last so their tier-75 defs also win any `lastValue` tie at
    # equal priority, matching "the operator overrides".
    evaluatedModules =
      collectModules "@base" null null null false ([internalModule] ++ modules)
      ++ evaluatedPackageModules
      ++ collectModules "@host" null null null false operatorModules
      ++ collectModules "@runtime" null null null false runtimeModules;
  in {
    inherit validatedPackageModules evaluatedModules;
  };
in {
  inherit evalModule collectEvaluationModules;
}
