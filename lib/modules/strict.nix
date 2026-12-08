##! lib/modules/strict.nix — Package authorship, runtime-lane boundaries, and strict/freeform enforcement.
{
  lists,
  strings,
  isMkIf,
  isMkMerge,
  isOverride,
  isOrder,
  deepMerge,
  submoduleParts,
  ownerForProvenance,
}: let
  # Package modules may define only these module-engine diagnostic channels
  # without declaring their options. They cannot materialize runtime state.
  packageEngineDefinitionRoots = ["assertions" "warnings"];

  enforceEvaluation = {
    lib,
    pkgs,
    evaluatedModules,
    allOptionDecls,
    declarationsByPath,
    optionMap,
    finalConfig,
    enforcePackageAuthorship,
    enforceRuntimeDeclarations,
    checkDefinitionPaths,
  }: let
    # Enumerate concrete leaf paths authored by each package module without
    # forcing `mkIf` conditions so authorship rejects unauthorized paths even
    # when inactive.
    submoduleDeclaresImmediateEnable = optionType: let
      elementType = optionType._elementType or null;
      moduleSpec =
        if elementType != null
        then elementType._submodule or null
        else null;
      modules =
        if builtins.isList moduleSpec
        then moduleSpec
        else lists.optional (moduleSpec != null) moduleSpec;
      declaresEnable = module: let
        evaluated = builtins.tryEval (
          if builtins.isFunction module
          then
            module {
              config = {};
              options = {};
              inherit lib pkgs;
              name = "<authorship-entry>";
            }
          else module
        );
        declaredOptions =
          if evaluated.success && builtins.isAttrs evaluated.value
          then evaluated.value.options or {}
          else {};
      in
        builtins.hasAttr "enable" declaredOptions;
    in
      builtins.any declaresEnable modules;

    definitionEntryPaths = detectNestedEnable: path: name: value:
      if isMkIf value
      then definitionEntryPaths detectNestedEnable path name value._value
      else if isMkMerge value
      then builtins.concatLists (builtins.map (definitionEntryPaths detectNestedEnable path name) value._values)
      else if isOverride value || isOrder value
      then definitionEntryPaths detectNestedEnable path name value._value
      else if detectNestedEnable && builtins.isAttrs value && value ? enable
      then [(path ++ [name "enable"])]
      else [(path ++ [name])];

    definitionPaths = detectNestedEnable: path: value:
      if isMkIf value
      then definitionPaths detectNestedEnable path value._value
      else if isMkMerge value
      then builtins.concatLists (builtins.map (definitionPaths detectNestedEnable path) value._values)
      else if isOverride value || isOrder value
      then definitionPaths detectNestedEnable path value._value
      else if builtins.isAttrs value
      then
        builtins.concatLists (builtins.map
          (name: definitionEntryPaths detectNestedEnable path name value.${name})
          (builtins.attrNames value))
      else [path];

    configLeafPaths = path: value: let
      key = builtins.concatStringsSep "." path;
      declaration =
        if path != [] && optionMap ? ${key}
        then optionMap.${key}
        else null;
      documentType =
        if declaration != null
        then declaration.option.type._aosDocType or {}
        else {};
      containsNamedDefinitions = (documentType.kind or null) == "attrs-of";
      detectsNestedEnable =
        declaration
        != null
        && containsNamedDefinitions
        && submoduleDeclaresImmediateEnable declaration.option.type;
    in
      # A declared option is one authored leaf unless it is an attribute-set
      # extension surface. Those dynamic entries must remain visible so
      # packages cannot hide writes to nested foreign `enable` options.
      if declaration != null
      then
        if containsNamedDefinitions
        then definitionPaths detectsNestedEnable path value
        else [path]
      else if isMkIf value
      then configLeafPaths path value._value
      else if isMkMerge value
      then builtins.concatLists (builtins.map (configLeafPaths path) value._values)
      else if isOverride value || isOrder value
      then configLeafPaths path value._value
      # Derivations and package-like output records are option leaves even
      # though Nix represents them as attribute sets.
      else if builtins.isAttrs value && (value ? outPath || (value.type or null) == "derivation")
      then [path]
      else if builtins.isAttrs value
      then
        builtins.concatLists (builtins.map
          (name: configLeafPaths (path ++ [name]) value.${name})
          (builtins.attrNames value))
      else [path];

    # Use the merged declaration's extension owner, independent of module order.
    authorshipDeclarations = builtins.listToAttrs (builtins.map (decl: {
        name = builtins.toJSON decl.path;
        value = decl;
      })
      (builtins.filter (decl: decl.path != []) (builtins.attrValues optionMap)));

    nearestDeclaration = path: let
      prefixes = builtins.genList (index:
        builtins.toJSON (lists.take (index + 1) path))
      (builtins.length path);
      matching = builtins.filter (name: builtins.hasAttr name authorshipDeclarations) prefixes;
    in
      if matching == []
      then null
      else authorshipDeclarations.${builtins.elemAt matching (builtins.length matching - 1)};

    authorizePackagePath = module: path: let
      package = strings.removePrefix "package:" module._provenance;
      root =
        if path == []
        then ""
        else builtins.head path;
      declaration = nearestDeclaration path;
      declarationOwner =
        if declaration == null
        then null
        else ownerForProvenance (declaration.provenance or "@base");
      foreignEnable =
        declarationOwner
        != package
        && path != []
        && builtins.elemAt path (builtins.length path - 1) == "enable";
      pathStr = builtins.concatStringsSep "." path;
    in
      if builtins.elem root packageEngineDefinitionRoots
      then true
      else if declaration == null
      then throw "evalModules: package '${package}' writes undeclared option '${pathStr}'"
      else if declarationOwner == package
      then true
      else if declaration.option.extensible or false
      then true
      else if foreignEnable
      then throw "evalModules: package '${package}' may not write foreign enable path '${pathStr}'"
      else throw "evalModules: package '${package}' writes non-extensible option '${pathStr}' declared by '${declarationOwner}'";

    packageAuthorshipCheck =
      if !enforcePackageAuthorship
      then true
      else
        builtins.foldl'
        (checked: module:
          if !strings.hasPrefix "package:" (module._provenance or "")
          then checked
          else
            builtins.foldl'
            (inner: path: builtins.seq inner (authorizePackagePath module path))
            checked
            (configLeafPaths [] module.config))
        true
        evaluatedModules;

    runtimeProvisioningCheck =
      builtins.foldl'
      (checked: module:
        if !builtins.elem (module._provenance or "") ["@runtime" "@runtime-import"]
        then checked
        else
          builtins.foldl'
          (inner: path:
            if lists.take 2 path == ["aos" "provisioning"]
            then throw "evalModules: runtime module writes forbidden initrd-only path '${builtins.concatStringsSep "." path}'"
            else inner)
          checked
          (configLeafPaths [] module.config))
      true
      evaluatedModules;

    runtimeDeclarationCheck = let
      hasDeclaredPrefix = path:
        builtins.any
        (length:
          optionMap
          ? ${builtins.concatStringsSep "." (lists.take length path)})
        (builtins.genList (index: index + 1) (builtins.length path));
    in
      if !enforceRuntimeDeclarations
      then true
      else
        builtins.foldl'
        (checked: module:
          if !builtins.elem (module._provenance or "") ["@runtime" "@runtime-import"]
          then checked
          else
            builtins.foldl'
            (inner: path:
              if hasDeclaredPrefix path
              then inner
              else throw "evalModules: ${module._provenance} module '${module._file}' writes undeclared option '${builtins.concatStringsSep "." path}'")
            checked
            (configLeafPaths [] module.config))
        true
        evaluatedModules;

    authorizePackageDeclaration = decl: let
      package = strings.removePrefix "package:" decl.provenance;
      pathStr = builtins.concatStringsSep "." decl.path;
      samePath =
        builtins.filter
        (candidate: candidate.path == decl.path)
        declarationsByPath.${pathStr};
      declaringOwners = lists.unique (builtins.map
        (candidate: ownerForProvenance (candidate.provenance or "@base"))
        samePath);
      extensibleDeclarations =
        builtins.filter
        (candidate: candidate.option.extensible)
        samePath;
      extensibleTypes =
        builtins.map
        (candidate: submoduleParts candidate.option.type)
        extensibleDeclarations;
      baseSubmodule =
        if extensibleTypes == []
        then null
        else builtins.head extensibleTypes;
      scalarBase =
        if extensibleDeclarations == []
        then null
        else builtins.head extensibleDeclarations;
      sharedSubmodule =
        baseSubmodule
        != null
        && builtins.all
        (candidate: let
          parts = submoduleParts candidate.option.type;
        in
          parts != null && parts.isAttrsOf == baseSubmodule.isAttrsOf)
        samePath;
      specializedScalar =
        scalarBase
        != null
        && scalarBase.provenance == "@base"
        && submoduleParts scalarBase.option.type == null
        && builtins.all
        (candidate: candidate.option.type.name == scalarBase.option.type.name)
        samePath
        && builtins.all (owner: builtins.elem owner ["@base" package]) declaringOwners;
    in
      if declaringOwners == [package] || sharedSubmodule || specializedScalar
      then true
      else throw "evalModules: package '${package}' does not uniquely own declaration '${pathStr}'";

    packageDeclarationCheck =
      builtins.foldl'
      (checked: decl:
        if strings.hasPrefix "package:" (decl.provenance or "")
        then builtins.seq checked (authorizePackageDeclaration decl)
        else checked)
      true
      allOptionDecls;

    freeformType = finalConfig._module.freeformType or null;
    isStrict = finalConfig._module.strict or false;

    matchesCheckedPath = path:
      builtins.any
      (prefix:
        lists.take (builtins.length prefix) path
        == prefix
        || lists.take (builtins.length path) prefix == path)
      checkDefinitionPaths;

    configWithFreeform = builtins.seq runtimeProvisioningCheck (builtins.seq runtimeDeclarationCheck (builtins.seq packageDeclarationCheck (builtins.seq packageAuthorshipCheck (
      if freeformType == null && !isStrict && checkDefinitionPaths == []
      then finalConfig
      else let
        declaredLeafSet = optionMap;

        declaredPrefixSet = let
          prefixesOf = key: let
            parts = strings.splitString "." key;
            n = builtins.length parts;
          in
            builtins.genList (
              i:
                builtins.concatStringsSep "." (
                  builtins.genList (j: builtins.elemAt parts j) (i + 1)
                )
            ) (n - 1);
          allPrefixes = builtins.concatLists (
            builtins.map prefixesOf (builtins.attrNames declaredLeafSet)
          );
        in
          builtins.listToAttrs (
            builtins.map (p: {
              name = p;
              value = true;
            })
            allPrefixes
          );

        findUndeclaredInModule = file: config: let
          go = path: conditions: val: let
            key = builtins.concatStringsSep "." path;
            descend = builtins.concatMap (name: go (path ++ [name]) conditions val.${name}) (builtins.attrNames val);
            relevant =
              isStrict
              || freeformType != null
              || matchesCheckedPath path;
          in
            # Declared leaves own their own type checking. Do not force their
            # values or guards while checking the surrounding module's keys.
            if !relevant || key == "_module" || declaredLeafSet ? ${key}
            then []
            else if isMkIf val
            then go path (conditions ++ [val._condition]) val._value
            else if isMkMerge val
            then builtins.concatMap (value: go path conditions value) val._values
            else if isOverride val || isOrder val
            then go path conditions val._value
            else if builtins.isAttrs val && (path == [] || declaredPrefixSet ? ${key})
            then descend
            else if path == [] || !(builtins.all (condition: condition) conditions)
            then []
            else [
              {
                inherit path file;
                value = val;
              }
            ];
        in
          go [] [] config;

        undeclaredDefs = builtins.concatLists (
          builtins.map (
            m: findUndeclaredInModule m._file m.config
          )
          evaluatedModules
        );
        checkedDefs = builtins.filter (definition: matchesCheckedPath definition.path) undeclaredDefs;
        reject = definitions:
          throw ''
            The following option(s) are not declared:
            ${builtins.concatStringsSep "\n" (builtins.map
              (definition: "  - '${builtins.concatStringsSep "." definition.path}' (defined in ${definition.file})")
              definitions)}

            This evaluation rejects undeclared options in its checked paths.
          '';
      in
        if checkedDefs != []
        then reject checkedDefs
        else if undeclaredDefs == []
        then finalConfig
        else if freeformType != null
        then let
          setAt = path: value: acc:
            if path == []
            then value
            else let
              head = builtins.head path;
              rest = builtins.genList (i: builtins.elemAt path (i + 1)) (builtins.length path - 1);
            in
              acc
              // {${head} = setAt rest value (acc.${head} or {});};
          freeformTree =
            builtins.foldl' (
              acc: d: setAt d.path d.value acc
            ) {}
            undeclaredDefs;
          merged = freeformType.merge [] [
            {
              file = "<freeform>";
              value = freeformTree;
            }
          ];
        in
          deepMerge merged finalConfig
        else reject undeclaredDefs
    ))));
  in {
    inherit configWithFreeform;
  };
in {
  inherit enforceEvaluation;
}
