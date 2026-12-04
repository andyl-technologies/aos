##! lib/modules/provenance.nix — Resolver-controlled provenance markers, visibility, and ownership queries.
{
  lists,
  attrsets,
  strings,
  isMkIf,
  isMkMerge,
  isOverride,
  isOrder,
}: let
  ownerForProvenance = provenance:
    if provenance == null || provenance == "@base"
    then "@base"
    else if provenance == "@host" || provenance == "@host-import" || provenance == "@runtime" || provenance == "@runtime-import"
    then "@host"
    else if strings.hasPrefix "package:" provenance
    then strings.removePrefix "package:" provenance
    else throw "evalModules: invalid engine provenance stamp '${provenance}'";

  isPackageValue = value:
    builtins.isAttrs value
    && (
      value
      ? outPath
      || value ? drvPath
      || (value ? type && value.type == "derivation")
    );

  peelOwnedDef = file: provenance: condition: priority: value:
    if isOverride value
    then peelOwnedDef file provenance condition value._priority value._value
    else if isMkIf value
    then peelOwnedDef file provenance (condition && value._condition) priority value._value
    else if isMkMerge value
    then
      builtins.concatLists (builtins.map
        (v: peelOwnedDef file provenance condition priority v)
        value._values)
    else if isOrder value
    then peelOwnedDef file provenance condition priority value._value
    else [{inherit file provenance condition priority value;}];

  defBasePriority = d:
    if isOverride d.value
    then d.value._priority
    else if builtins.elem (d.provenance or "@base") ["@host" "@runtime"]
    then 75
    else 100;

  peelOrderValue = value:
    if isOrder value
    then peelOrderValue value._value
    else value;

  mkProvenance = {
    allOptionDecls,
    validatedPackageModules,
    optionMap,
    configForOption,
    finalConfig,
    configWithFreeform,
  }: let
    packageOwnedRoots = lists.unique (builtins.map
      (decl: builtins.head decl.path)
      (builtins.filter
        (decl:
          decl.path
          != []
          && strings.hasPrefix "package:" (decl.provenance or ""))
        allOptionDecls));

    visibleConfigFor = provenance:
      if !strings.hasPrefix "package:" provenance
      then finalConfig
      else let
        package = strings.removePrefix "package:" provenance;
        declaredRoots = lists.unique (builtins.map
          (decl: builtins.head decl.path)
          (builtins.filter
            (decl:
              decl.path
              != []
              && ownerForProvenance (decl.provenance or "@base") == package)
            allOptionDecls));
        extensibleRoots = lists.unique (builtins.map
          (decl: builtins.head decl.path)
          (builtins.filter
            (decl: decl.path != [] && (decl.option.extensible or false))
            allOptionDecls));
        allowedRoots = declaredRoots ++ extensibleRoots;
        foreignPackageRoots =
          builtins.filter
          (root: !builtins.elem root allowedRoots)
          packageOwnedRoots;
      in
        finalConfig
        // builtins.listToAttrs (builtins.map
          (root:
            attrsets.nameValuePair root (throw
              "evalModules: package '${package}' reads undeclared package root '${root}'"))
          foreignPackageRoots);

    defaultDependencyOwners = lists.unique (builtins.map
      (decl: ownerForProvenance decl.provenance)
      (builtins.filter
        # Owner discovery must inspect declaration metadata only. A default
        # may read another option in this same recursive fixed point.
        (decl: (decl.provenance or "@base") != "@base")
        allOptionDecls));

    # Nix does not expose general config-read tracing. Preserve the one
    # dependency edge we can identify exactly: a value supplied by an option
    # declaration's synthetic default. A tiny, owner-specific store context is
    # invisible to the option type and serialized value, but is retained when
    # another definition directly projects that default into an artifact.
    defaultDependencyMarkers = builtins.listToAttrs (builtins.map (owner: let
      marker =
        builtins.toFile
        "aos-option-default-${builtins.substring 0 16 (builtins.hashString "sha256" owner)}"
        owner;
    in
      attrsets.nameValuePair
      (builtins.unsafeDiscardStringContext (builtins.toString marker))
      owner)
    defaultDependencyOwners);

    # Every nested evaluation uses the same owner-specific marker identity.
    # Enumerate authenticated owners without forcing their recursive config.
    provenanceMarkerPaths =
      builtins.map (owner:
        builtins.unsafeDiscardStringContext (builtins.toString (builtins.toFile
          "aos-option-default-${builtins.substring 0 16 (builtins.hashString "sha256" owner)}"
          owner)))
      (lists.unique (["@base" "@host"]
        ++ defaultDependencyOwners
        ++ builtins.map (record: record.name) validatedPackageModules));

    withoutProvenance = value: let
      strip = current:
        if builtins.isString current
        then
          builtins.appendContext (builtins.unsafeDiscardStringContext current)
          (attrsets.filterAttrs (path: _: !(builtins.elem path provenanceMarkerPaths))
            (builtins.getContext current))
        else if builtins.isList current
        then builtins.map strip current
        else if builtins.isAttrs current && !(isPackageValue current)
        then builtins.mapAttrs (_: strip) current
        else current;
    in
      # Authorship validation still sees the original annotated fixed point.
      builtins.seq configWithFreeform (strip value);

    tagDefaultDependency = provenance: value: let
      owner = ownerForProvenance provenance;
      markerPaths = builtins.attrNames (attrsets.filterAttrs (_: candidate: candidate == owner) defaultDependencyMarkers);
      markerContext = builtins.listToAttrs (builtins.map
        (marker: attrsets.nameValuePair marker {path = true;})
        markerPaths);
      tag = current:
        if markerPaths == []
        then current
        else if builtins.isString current
        then builtins.appendContext current markerContext
        else if builtins.isList current
        then builtins.map tag current
        # Option declarations describe values; their prose and schemas are
        # metadata, not runtime dependencies of a default value.
        else if builtins.isAttrs current && (current._type or null) == "option"
        then current
        else if builtins.isAttrs current && !(isPackageValue current)
        then
          builtins.mapAttrs (name: child:
            if name == "_module"
            then child
            else tag child)
          current
        else current;
    in
      tag value;

    dependencyOwnersForValue = value: let
      collect = current:
        if builtins.isString current
        then
          builtins.map
          (marker: defaultDependencyMarkers.${marker})
          (builtins.filter
            (marker: builtins.hasAttr marker defaultDependencyMarkers)
            (builtins.attrNames (builtins.getContext current)))
        else if builtins.isList current
        then builtins.concatLists (builtins.map collect current)
        else if builtins.isAttrs current && !(isPackageValue current)
        then
          builtins.concatLists (builtins.map
            (name:
              if name == "_module"
              then []
              else collect current.${name})
            (builtins.attrNames current))
        else [];
    in
      lists.unique (collect value);

    chooseOwner = description: defs: let
      active = builtins.filter (d: d.condition) defs;
      minPriority =
        builtins.foldl'
        (acc: d:
          if d.priority < acc
          then d.priority
          else acc)
        9999
        active;
      winners = builtins.filter (d: d.priority == minPriority) active;
      owners = lists.unique (builtins.concatLists (builtins.map (d: let
        source = ownerForProvenance d.provenance;
        dependencies = dependencyOwnersForValue d.value;
      in
        if dependencies != [] && builtins.elem source ["@base" "@host"]
        then dependencies
        else [source] ++ dependencies)
      winners));
    in
      if owners == []
      then "@base"
      else if builtins.length owners == 1
      then builtins.head owners
      else throw "evalModules: artifact '${description}' has definitions from multiple owners: ${builtins.concatStringsSep ", " owners}";

    optionDefs = path: let
      key = builtins.concatStringsSep "." path;
    in
      if !(optionMap ? ${key})
      then throw "evalModules: provenance query names undeclared option '${key}'"
      else configForOption optionMap.${key};

    nestedOptionDefs = path: segments:
      builtins.foldl'
      (defs: segment:
        builtins.concatLists (builtins.map (def:
          if builtins.isAttrs def.value && builtins.hasAttr segment def.value
          then peelOwnedDef def.file def.provenance def.condition def.priority def.value.${segment}
          else [])
        defs))
      (builtins.concatLists (builtins.map (def:
        peelOwnedDef def.file (def.provenance or "@base") true (defBasePriority def) def.value)
      (optionDefs path)))
      segments;

    attrDefsFor = path: name:
      builtins.concatLists (builtins.map (d:
        builtins.concatLists (builtins.map (outer:
          if builtins.isAttrs outer.value && builtins.hasAttr name outer.value
          then peelOwnedDef outer.file outer.provenance outer.condition outer.priority outer.value.${name}
          else [])
        (peelOwnedDef d.file (d.provenance or "@base") true (defBasePriority d) d.value)))
      (optionDefs path));

    # Resolver-only ownership queries passed to modules as the `provenance`
    # argument. These inspect engine-stamped definition records, never `_file`
    # or module-authored metadata.
    provenanceQueries = {
      withoutAnnotations = withoutProvenance;
      packageNames = builtins.map (record: record.name) validatedPackageModules;

      definitionsOfNestedAttr = path: segments:
        builtins.map (def: {
          inherit (def) file provenance priority;
          owner = ownerForProvenance def.provenance;
        }) (builtins.filter (def: def.condition) (nestedOptionDefs path segments));

      ownerOfOption = path: let
        defs = builtins.concatLists (builtins.map (d:
          peelOwnedDef d.file (d.provenance or "@base") true (defBasePriority d) d.value)
        (optionDefs path));
      in
        chooseOwner (builtins.concatStringsSep "." path) defs;

      ownerOfAttr = path: name:
        chooseOwner "${builtins.concatStringsSep "." path}.${name}" (attrDefsFor path name);

      # Returns every active authenticated owner whose definition adds to one
      # dynamic attribute, independent of merge priority.
      dependencyOwnersOfAttr = path: name:
        lists.unique (builtins.concatLists (builtins.map (d: let
          source = ownerForProvenance d.provenance;
          dependencies = dependencyOwnersForValue d.value;
        in
          if dependencies != [] && builtins.elem source ["@base" "@host"]
          then dependencies
          else [source] ++ dependencies)
        (builtins.filter (d: d.condition) (attrDefsFor path name))));

      # Resolver-stamped source records for collision checks. Values are not
      # exposed so callers cannot build an alternate merge path.
      definitionsOfAttr = path: name:
        builtins.map (d: {
          inherit (d) file priority;
          owner = ownerForProvenance d.provenance;
        }) (builtins.filter (d: d.condition) (attrDefsFor path name));

      ownerOfListString = path: wanted: let
        defs = builtins.concatLists (builtins.map (d:
          builtins.map (value: value // {value = wanted;})
          (builtins.filter
            (value:
              builtins.isList value.value
              && builtins.any
              (item: builtins.toString (peelOrderValue item) == wanted)
              value.value)
            (peelOwnedDef d.file (d.provenance or "@base") true (defBasePriority d) d.value)))
        (optionDefs path));
      in
        chooseOwner "${builtins.concatStringsSep "." path} item ${wanted}" defs;

      ownerOfListAttr = path: field: wanted: let
        defs = builtins.concatLists (builtins.map (d:
          builtins.map (value: value // {value = wanted;})
          (builtins.filter
            (value:
              builtins.isList value.value
              && builtins.any
              (item: let
                normalized = peelOrderValue item;
              in
                builtins.isAttrs normalized
                && normalized ? ${field}
                && normalized.${field} == wanted)
              value.value)
            (peelOwnedDef d.file (d.provenance or "@base") true (defBasePriority d) d.value)))
        (optionDefs path));
      in
        chooseOwner "${builtins.concatStringsSep "." path} item ${field}=${wanted}" defs;
    };
  in {
    inherit
      visibleConfigFor
      withoutProvenance
      tagDefaultDependency
      provenanceQueries
      ;
  };
in {
  inherit ownerForProvenance mkProvenance;
}
