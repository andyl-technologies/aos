##! lib/modules/options.nix — Option constructors, module markers, and option-tree helpers.
{types}: let
  # Sentinel value for "no default provided" (distinct from default = null).
  _noDefault = {
    _type = "noDefault";
  };
  isNoDefault = v: builtins.isAttrs v && v ? _type && v._type == "noDefault";

  mkOption = {
    type ? types.anything,
    default ? _noDefault,
    defaultText ? null,
    description ? "",
    example ? null,
    readOnly ? false,
    apply ? null,
    visible ? true,
    internal ? false,
    deprecated ? null,
    replacement ? null,
    extensible ? false,
  } @ args: {
    # Presence is metadata; inspecting the lazy value could execute a default.
    _hasDefault = args ? default;
    _type = "option";
    inherit
      type
      default
      defaultText
      description
      example
      readOnly
      apply
      visible
      internal
      deprecated
      replacement
      extensible
      ;
  };

  mkIf = condition: value: {
    _type = "if";
    _condition = condition;
    _value = value;
  };

  mkMerge = values: {
    _type = "merge";
    _values = values;
  };

  # Lower priority number = higher precedence. Normal values have priority 100.
  mkOverride = priority: value: {
    _type = "override";
    _priority = priority;
    _value = value;
  };

  mkDefault = value: mkOverride 1000 value;
  mkForce = value: mkOverride 50 value;

  mkOrder = priority: value: {
    _type = "order";
    _priority = priority;
    _value = value;
  };

  mkBefore = value: mkOrder 500 value;
  mkAfter = value: mkOrder 1500 value;

  mkEnableOption = nameOrDescription:
    mkOption {
      type = types.bool;
      default = false;
      example = true;
      description = "Whether to enable ${nameOrDescription}.";
    };

  mkPackageOption = pkgsArg: name: {
    default ? null,
    nullable ? false,
    example ? null,
    extraDescription ? "",
  }: let
    nameList =
      if builtins.isList name
      then name
      else [name];
    displayName = builtins.concatStringsSep "." nameList;
    resolveDefault = builtins.foldl' (acc: n: acc.${n}) pkgsArg nameList;
    actualDefault =
      if default != null
      then default
      else if nullable
      then null
      else resolveDefault;
  in
    mkOption {
      type =
        if nullable
        then types.nullOr types.package
        else types.package;
      default = actualDefault;
      example =
        if example != null
        then example
        else actualDefault;
      description = ''
        The ${displayName} package to use.${
          if extraDescription != ""
          then "\n\n${extraDescription}"
          else ""
        }
      '';
    };

  isMkIf = v: builtins.isAttrs v && v ? _type && v._type == "if";
  isMkMerge = v: builtins.isAttrs v && v ? _type && v._type == "merge";
  isOverride = v: builtins.isAttrs v && v ? _type && v._type == "override";
  isOption = v: builtins.isAttrs v && v ? _type && v._type == "option";
  isOrder = v: builtins.isAttrs v && v ? _type && v._type == "order";

  deepMerge = lhs: rhs:
    if builtins.isAttrs lhs && builtins.isAttrs rhs
    then let
      allNames = builtins.attrNames (lhs // rhs);
    in
      builtins.listToAttrs (
        builtins.map (name: {
          inherit name;
          value = let
            lHas = builtins.hasAttr name lhs;
            rHas = builtins.hasAttr name rhs;
          in
            if lHas && rHas
            then deepMerge lhs.${name} rhs.${name}
            else if rHas
            then rhs.${name}
            else lhs.${name};
        })
        allNames
      )
    else rhs;

  resolveIfs = value:
    if isMkIf value
    then
      if value._condition
      then resolveIfs value._value
      else {}
    else if isMkMerge value
    then builtins.foldl' deepMerge {} (builtins.map resolveIfs value._values)
    else if isOverride value
    then resolveIfs value._value
    else if builtins.isAttrs value
    then let
      names = builtins.attrNames value;
    in
      builtins.listToAttrs (
        builtins.concatLists (
          builtins.map (
            name: let
              v = value.${name};
            in
              if isMkIf v
              then
                if v._condition
                then [
                  {
                    inherit name;
                    value = resolveIfs v._value;
                  }
                ]
                else []
              else [
                {
                  inherit name;
                  value = resolveIfs v;
                }
              ]
          )
          names
        )
      )
    else value;

  collectOptions = prefix: optionTree: file: provenance:
    if isOption optionTree
    then [
      {
        path = prefix;
        option = optionTree;
        inherit file provenance;
      }
    ]
    else if builtins.isAttrs optionTree
    then
      builtins.concatLists (
        builtins.map (name: collectOptions (prefix ++ [name]) optionTree.${name} file provenance) (
          builtins.attrNames optionTree
        )
      )
    else [];

  getPath = path: attrs:
    builtins.foldl' (
      acc: key:
        if builtins.isAttrs acc && builtins.hasAttr key acc
        then acc.${key}
        else null
    )
    attrs
    path;

  # Assemble a nested attrset from path/value pairs without repeatedly merging
  # the entire prefix tree.
  nestByPath = mergeParent: entries: let
    atCurrentPath = builtins.filter (entry: entry.path == []) entries;
    childEntries = builtins.filter (entry: entry.path != []) entries;
    children = builtins.groupBy (entry: builtins.head entry.path) childEntries;
    childTree = builtins.mapAttrs (_: nested:
      nestByPath mergeParent (builtins.map (entry:
        entry // {path = builtins.tail entry.path;})
      nested))
    children;
  in
    if atCurrentPath == []
    then childTree
    else if childEntries == []
    then (builtins.head atCurrentPath).value
    else mergeParent (builtins.head atCurrentPath).value childTree;

  # Expose declarations and lazily merged values to module functions without
  # forcing unrelated config branches.
  mkOptionsTree = entries:
    nestByPath (parent: children: parent // children) (builtins.map (entry: {
        inherit (entry) path;
        value =
          entry.option
          // {
            inherit (entry) path definitions;
            isDefined = entry.definitions != [];
            value = entry.finalValue;
          };
      })
      (builtins.attrValues entries));

  # Feature modules may add fields to the same nested option type. Preserve
  # both submodule schemas instead of silently replacing the earlier one.
  submoduleParts = optionType: let
    elementType = optionType._elementType or null;
    nestedType =
      if elementType != null
      then elementType
      else optionType;
    modules = nestedType._submodule or null;
    originRecords =
      if builtins.isAttrs modules && modules ? _aosOriginRecords
      then modules._aosOriginRecords
      else null;
  in
    if modules == null
    then null
    else {
      isAttrsOf = elementType != null;
      modules =
        if originRecords != null
        then builtins.map (record: record.module) originRecords
        else if builtins.isList modules
        then modules
        else [modules];
      inherit originRecords;
    };

  mergeOptionDeclarations = earlier: later: let
    earlierParts = submoduleParts earlier.option.type;
    laterParts = submoduleParts later.option.type;
    compatibleSubmodules =
      earlierParts
      != null
      && laterParts != null
      && earlierParts.isAttrsOf == laterParts.isAttrsOf;
    recordsFor = decl: parts:
      if parts.originRecords != null
      then parts.originRecords
      else
        builtins.map
        (module: {
          inherit module;
          provenance = decl.provenance;
          file = decl.file;
        })
        parts.modules;
    mergedSubmodule = types.submodule {
      _aosOriginRecords = recordsFor earlier earlierParts ++ recordsFor later laterParts;
    };
    mergedType =
      if earlierParts.isAttrsOf
      then
        if (earlier.option.type._lazyAttrsOf or false) || (later.option.type._lazyAttrsOf or false)
        then types.lazyAttrsOf mergedSubmodule
        else types.attrsOf mergedSubmodule
      else mergedSubmodule;
    earlierDefault = earlier.option.default;
    laterDefault = later.option.default;
    mergedDefault =
      if isNoDefault laterDefault
      then earlierDefault
      else if isNoDefault earlierDefault || earlierDefault == laterDefault
      then laterDefault
      else throw "The option '${builtins.concatStringsSep "." later.path}' has conflicting submodule defaults.";
    declaration =
      if earlier.option.extensible
      then earlier
      else later;
  in
    if !compatibleSubmodules
    then later
    else if earlier.option.apply != null && later.option.apply != null
    then throw "The option '${builtins.concatStringsSep "." later.path}' has multiple submodule apply functions."
    else
      declaration
      // {
        option =
          declaration.option
          // {
            type = mergedType;
            default = mergedDefault;
            _hasDefault = (earlier.option._hasDefault or false) || (later.option._hasDefault or false);
            apply =
              if later.option.apply != null
              then later.option.apply
              else earlier.option.apply;
            extensible = earlier.option.extensible || later.option.extensible;
          };
      };

  # Synthetic internal module declaring the three `_module.*` options used by
  # the engine itself.
  mkInternalModule = seededArgs: {
    _file = "<AOS internal: _module option declarations>";
    options._module = {
      args = mkOption {
        type = types.attrs;
        default = {};
        internal = true;
        description = ''
          Additional arguments passed to every module function.
          Seeded from `evalModules`' `extraArgs` / `specialArgs`
          parameters; modules may also extend it via
          `config._module.args.<name> = …`.
        '';
      };
      freeformType = mkOption {
        type = types.nullOr types.optionType;
        default = null;
        internal = true;
        description = ''
          When non-null, config paths with no matching option
          declaration are merged through this type's `merge`
          function rather than being rejected. Mirrors nixpkgs'
          freeform modules (NixOS RFC 42). May also be written as a
          top-level module attribute (`{ freeformType = …; … }`).
        '';
      };
      strict = mkOption {
        type = types.bool;
        default = false;
        internal = true;
        description = ''
          When true and `_module.freeformType` is null, any config
          path with no matching option declaration throws at eval
          time with a readable error pointing at its source file.
          Scoped per evaluation — safe to turn on for a single
          submodule. May also be written as a top-level module
          attribute (`{ strict = true; … }`).
        '';
      };
    };
    config._module.args = seededArgs;
  };
in {
  inherit
    _noDefault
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
    isMkIf
    isMkMerge
    isOverride
    isOption
    isOrder
    deepMerge
    resolveIfs
    collectOptions
    getPath
    nestByPath
    mkOptionsTree
    submoduleParts
    mergeOptionDeclarations
    mkInternalModule
    ;
}
