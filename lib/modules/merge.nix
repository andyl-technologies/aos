##! lib/modules/merge.nix — Definition-tree collection and per-option value merging.
{
  lists,
  isMkIf,
  isMkMerge,
  isOverride,
  isNoDefault,
  deepMerge,
  nestByPath,
}: let
  expandFragment = fragment: let
    value = fragment.value;
  in
    if isMkMerge value
    then
      builtins.concatMap (branch:
        expandFragment (fragment // {value = branch;}))
      value._values
    else if isMkIf value
    then
      expandFragment (fragment
        // {
          value = value._value;
          conditions = fragment.conditions ++ [value._condition];
        })
    else [fragment];

  definitionFromFragment = fragment:
    {
      inherit (fragment) file provenance value;
    }
    // (
      if fragment.conditions == []
      then {}
      else {
        condition = lists.foldr (outer: inner: inner && outer) true fragment.conditions;
      }
    );

  definitionTree = fragments: paths: let
    expanded = builtins.concatMap expandFragment fragments;
    nestedPaths = builtins.filter (path: path != []) paths;
    pathsByFirstKey = builtins.groupBy builtins.head nestedPaths;
  in {
    definitions = builtins.map definitionFromFragment expanded;
    children = builtins.mapAttrs (key: nested:
      definitionTree
      (builtins.concatMap (fragment:
        if builtins.isAttrs fragment.value && builtins.hasAttr key fragment.value
        then [(fragment // {value = fragment.value.${key};})]
        else [])
      expanded)
      (builtins.map builtins.tail nested))
    pathsByFirstKey;
  };

  mergeEvaluation = {
    evaluatedModules,
    optionMap,
    tagDefaultDependency,
  }: let
    # Keep resolver-stamped provenance on every fragment as it descends.
    # Conditions remain thunks until the option merge decides whether a
    # definition is active.
    rootFragments =
      builtins.map (module: {
        value = module.config;
        file = module._file;
        provenance = module._provenance or null;
        conditions = [];
      })
      evaluatedModules;

    configDefinitions = definitionTree rootFragments (builtins.map (key:
      optionMap.${key}.path)
    (builtins.attrNames optionMap));

    configForOption = decl:
      (builtins.foldl' (node: key: node.children.${key}) configDefinitions decl.path).definitions;

    mergedOptions = builtins.listToAttrs (
      builtins.map (
        key: let
          decl = optionMap.${key};
          defs = configForOption decl;
          optType = decl.option.type;
          pathStr = builtins.concatStringsSep "." decl.path;

          # An attrsOf type can discover dynamic keys without deciding the
          # conditions that guard their values. Keep those conditions until
          # the per-key merge so one service may depend on a sibling's
          # already-merged configuration without recursing through the entire
          # service map.
          activeDefs =
            if optType._lazyAttrsOf or false
            then defs
            else builtins.filter (d: !(d ? condition) || d.condition) defs;

          # Unwrap override markers and assign priorities. Bare `@host` and
          # `@runtime` definitions sit in the reserved priority-75 band between
          # `mkForce` (50) and normal package definitions (100).
          unwrappedDefs =
            builtins.map (
              d:
                if isOverride d.value
                then
                  d
                  // {
                    value = d.value._value;
                    _priority = d.value._priority;
                  }
                else
                  d
                  // {
                    _priority =
                      if builtins.elem (d.provenance or null) ["@host" "@runtime"]
                      then 75
                      else 100;
                  }
            )
            activeDefs;

          minPriority =
            builtins.foldl' (
              acc: d:
                if d._priority < acc
                then d._priority
                else acc
            )
            9999
            unwrappedDefs;

          priorityFilteredDefs =
            if optType.mergeProvenanceByKey or false
            then unwrappedDefs
            else builtins.filter (d: d._priority == minPriority) unwrappedDefs;

          _readOnlyCheck =
            if (decl.option.readOnly or false) && builtins.length priorityFilteredDefs > 1
            then
              throw ''
                The option '${pathStr}' is read-only, but it has ${builtins.toString (builtins.length priorityFilteredDefs)} definitions:
                ${builtins.concatStringsSep "\n" (
                  builtins.map (d: "  - in ${d.file or "<unknown>"} (${builtins.typeOf d.value})") priorityFilteredDefs
                )}
              ''
            else null;

          mergedValue = builtins.seq _readOnlyCheck (
            if priorityFilteredDefs == []
            then
              if !(isNoDefault decl.option.default)
              then
                # Merge the default through the option type so type coercions
                # and nested submodule field defaults apply.
                optType.merge decl.path [
                  {
                    file = "<option-default:${pathStr}>";
                    provenance = decl.provenance or "@base";
                    value =
                      tagDefaultDependency
                      (decl.provenance or "@base")
                      decl.option.default;
                  }
                ]
              else throw "The option '${pathStr}' is used but has no definition and no default value."
            else optType.merge decl.path priorityFilteredDefs
          );

          checkedValue =
            if optType ? _elementType || optType.check mergedValue
            then mergedValue
            else throw "The option '${pathStr}' does not satisfy type '${optType.description}'.";

          finalValue =
            if decl.option.apply != null
            then decl.option.apply checkedValue
            else checkedValue;
        in {
          name = key;
          value = {
            path = decl.path;
            inherit finalValue;
            option = decl.option;
            definitions = defs;
          };
        }
      ) (builtins.attrNames optionMap)
    );

    finalConfig = nestByPath deepMerge (builtins.map (key: {
        path = mergedOptions.${key}.path;
        value = mergedOptions.${key}.finalValue;
      })
      (builtins.attrNames mergedOptions));
  in {
    inherit configForOption mergedOptions finalConfig;
  };
in {
  inherit mergeEvaluation;
}
