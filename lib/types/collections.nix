##! lib/types/collections.nix — Collection, union, nullable, and JSON option types.
{
  merge,
  modules,
}: let
  inherit
    (merge)
    lastValue
    showLoc
    showDefs
    isOrder
    deferredProperties
    peelProperties
    dischargeProperties
    mergeEqualOption
    addCheck
    ;
  inherit (modules) effectOutput;

  # Shared implementation for `attrsOf` and `lazyAttrsOf`.
  attrsOfWith = lazy: elemType: {
    name = "${
      if lazy
      then "lazyAttrsOf"
      else "attrsOf"
    }(${elemType.name})";
    description = "attribute set of ${elemType.description}";
    # Resolver provenance priority is applied independently to each dynamic
    # attribute, matching the ordinary mkOverride discharge performed here.
    # Without this marker a tier-75 host definition of one `/etc` entry would
    # discard every unrelated package/base entry in the attrsOf option.
    mergeProvenanceByKey = true;
    _elementType = elemType;
    _lazyAttrsOf = lazy;
    check = v: builtins.isAttrs v && builtins.all elemType.check (builtins.attrValues v);
    merge = loc: defs: let
      # Index each definition once. Scanning every definition for every key
      # makes large dynamic option sets quadratic during system evaluation.
      definitionsByKey = builtins.groupBy (entry: entry.name) (
        builtins.concatMap (def:
          map (name: {
            inherit name;
            value =
              def
              // {
                value = def.value.${name};
                _priority = def._priority or 100;
              };
          }) (builtins.attrNames def.value))
        defs
      );
      # For each key, collect its raw defs, unwrap override / mkIf /
      # mkMerge markers via dischargeProperties, and — critically —
      # drop keys whose def list became empty after filtering. A key
      # might be present in the outer attrset only as a `mkIf false`
      # contribution; in that case the key should not appear in the
      # final merged value at all, rather than hitting elemType.merge
      # with `[]` (which crashes any merge using `lastValue`).
      perKeyEntries = builtins.concatLists (
        builtins.map (
          key: let
            valueDefs = map (entry: entry.value) definitionsByKey.${key};
            # Unwrap override / mkIf / mkMerge markers at the sub-
            # attribute level and keep only defs at the winning
            # priority. This lets
            #   `some.nested.field = lib.mkDefault "…";`
            # and
            #   `some.nested.field = lib.mkIf cond "…";`
            # work exactly like top-level option definitions.
            # A container must see every active definition: resolver priority
            # belongs to the concrete nested leaf, not to the dynamic attr key
            # as a whole. Filtering here would let a host write to one field
            # and accidentally erase unrelated package fields, and would make
            # host priority 75 incorrectly beat a nested package mkForce 50.
            filteredDefs =
              if lazy && elemType ? _submodule
              # Submodule declarations must be available before their guarded
              # configuration is evaluated. A sibling option may supply the
              # guard; the nested evaluator discharges it at the concrete leaf.
              then deferredProperties valueDefs
              else if elemType.mergeProvenanceByKey or false || elemType ? _submodule
              then peelProperties valueDefs
              else dischargeProperties valueDefs;
          in
            if !lazy && filteredDefs == []
            then []
            else [
              {
                name = key;
                value = let
                  merged = elemType.merge (loc ++ [key]) filteredDefs;
                in
                  if elemType ? _elementType || elemType.check merged
                  then merged
                  else throw "The option '${showLoc (loc ++ [key])}' does not satisfy type '${elemType.description}'.";
              }
            ]
        )
        (builtins.attrNames definitionsByKey)
      );
    in
      builtins.listToAttrs perKeyEntries;
    _aosDocType = {
      kind = "attrs-of";
      value =
        elemType._aosDocType
        or {
          kind = "opaque";
          signature = elemType.description;
        };
      placeholder = "name";
    };
  };
in rec {
  ## Recursively mergeable canonical JSON, including typed deferred leaves.
  ## Functions, derivations, paths, and floating-point values are not JSON inputs.
  json = {
    name = "json";
    description = "canonical JSON value";
    mergeProvenanceByKey = true;
    check = value:
      value
      == null
      || builtins.isBool value
      || builtins.isString value
      || (builtins.isInt value && value >= -9007199254740991 && value <= 9007199254740991)
      || (builtins.isList value && builtins.all json.check value)
      || (builtins.isAttrs value
        && !(value ? outPath || value ? drvPath)
        && (
          if (value._type or null) == "aos-effect-output"
          then effectOutput.check value
          else builtins.all json.check (builtins.attrValues value)
        ));
    merge = loc: definitions: let
      active = peelProperties definitions;
      ordinaryObject = value: builtins.isAttrs value && !(value ? _type);
      merged =
        if builtins.all (definition: ordinaryObject definition.value) active
        then (attrsOf json).merge loc active
        else if builtins.all (definition: builtins.isList definition.value) active
        then (listOf json).merge loc (dischargeProperties active)
        else mergeEqualOption loc (dischargeProperties active);
    in
      if json.check merged
      then merged
      else throw "The option '${showLoc loc}' is not canonical JSON.";
    _aosDocType = {kind = "json";};
  };

  ## Supports `mkBefore` / `mkAfter` ordering markers at two levels:
  ##   1. Wrapped around the whole definition value — `config.path =
  ##      mkAfter [a b c];` — the marker's priority is distributed to
  ##      every element in the inner list.
  ##   2. Wrapped around individual list elements — `config.path =
  ##      [ (mkBefore a) b (mkAfter c) ];` — each element carries its
  ##      own priority.
  ##
  ## Runs `elemType.merge` on each list element individually with a
  ## single-definition wrapper, so element types with non-trivial merges
  ## (notably `submodule`) get per-element evaluation. For simple element
  ## types whose merge is `lastValue`, behaviour is unchanged vs. the
  ## pre-upgrade version.
  ## # Type
  ## `type -> type`
  listOf = elemType: {
    _nestedType = elemType;
    name = "listOf(${elemType.name})";
    description = "list of ${elemType.description}";
    check = v: builtins.isList v;
    merge = loc: defs: let
      # Wrap a single list element into a priority-tagged record. Honours
      # per-element `mkBefore` / `mkAfter` markers; otherwise inherits the
      # def-level default priority (`defPriority`).
      processElem = def: defPriority: elem:
        if isOrder elem
        then
          def
          // {
            value = elem._value;
            priority = elem._priority;
          }
        else
          def
          // {
            value = elem;
            priority = defPriority;
          };
      # Expand a def into its tagged element records. If the def's value
      # is itself an order marker (`mkAfter [...]`), the inner list is
      # extracted and the marker's priority becomes the default for every
      # element inside it.
      processDef = d:
        if isOrder d.value
        then builtins.map (processElem d d.value._priority) d.value._value
        else builtins.map (processElem d 1000) d.value;
      allElems = builtins.concatLists (builtins.map processDef defs);
      # Stable sort by priority (lower = earlier in the list).
      sorted = builtins.sort (a: b: a.priority < b.priority) allElems;
      resolveOne = i: e: let
        merged =
          elemType.merge
          (loc ++ ["[${builtins.toString i}]"])
          [
            (builtins.removeAttrs e ["priority"])
          ];
      in
        if elemType ? _elementType || elemType.check merged
        then merged
        else throw "The option '${showLoc loc}' has an element that does not satisfy type '${elemType.description}'.";
    in
      builtins.genList
      (i: resolveOne i (builtins.elemAt sorted i))
      (builtins.length sorted);
    _aosDocType = {
      kind = "list";
      element =
        elemType._aosDocType
        or {
          kind = "opaque";
          signature = elemType.description;
        };
      unique = false;
    };
  };

  ## Constrains a mergeable list while preserving its element module type.
  listWith = {
    elemType,
    maxItems,
    unique ? false,
    canonicalOrder ? false,
  }: let
    base = listOf elemType;
    valid = value: let
      # Equality and ordering compare JSON bytes. Contexts on the original
      # values still retain artifacts, but cannot be used as attribute names.
      encoded = builtins.map (item: builtins.unsafeDiscardStringContext (builtins.toJSON item)) value;
      names = builtins.attrNames (builtins.listToAttrs (builtins.map (name: {
          inherit name;
          value = true;
        })
        encoded));
    in
      builtins.length value
      <= maxItems
      && (!unique || builtins.length names == builtins.length encoded)
      && (!canonicalOrder || encoded == builtins.sort builtins.lessThan encoded);
  in
    assert builtins.isInt maxItems && maxItems >= 0;
    assert !canonicalOrder || unique;
      (addCheck base valid)
      // {
        _portable = true;
        _aosDocType =
          base._aosDocType
          // {
            max_items = maxItems;
            inherit unique;
            canonical_order = canonicalOrder;
          };
      };

  ## Constrains dynamic keys and cardinality without changing per-key merging.
  attrsWith = {
    elemType,
    maxEntries,
    keyMaxLength,
    keySyntax ? null,
  }: let
    base = attrsOf elemType;
    keyValid = key:
      builtins.stringLength key
      <= keyMaxLength
      && (
        if keySyntax == null
        then builtins.match ".*[[:cntrl:]].*" key == null
        else if keySyntax == "local-key-v1"
        then builtins.stringLength key <= 128 && builtins.match "[A-Za-z0-9._-]+" key != null
        else throw "Unsupported map key syntax '${keySyntax}'."
      );
    valid = value:
      builtins.length (builtins.attrNames value)
      <= maxEntries
      && builtins.all keyValid (builtins.attrNames value);
  in
    assert builtins.isInt maxEntries && maxEntries >= 0;
    assert builtins.isInt keyMaxLength && keyMaxLength > 0;
      (addCheck base valid)
      // {
        _portable = true;
        _aosDocType = {
          kind = "map";
          key = {
            max_length = keyMaxLength;
            syntax = keySyntax;
          };
          max_entries = maxEntries;
          value = elemType._aosDocType;
        };
      };

  ## A list of `elemType` that must contain at least one element after
  ## merging. Delegates checking and merging to `listOf` and rejects an
  ## empty result at evaluation time.
  ## # Type
  ## `type -> type`
  nonEmptyListOf = elemType: let
    base = listOf elemType;
  in
    base
    // {
      name = "nonEmptyListOf(${elemType.name})";
      description = "non-empty ${base.description}";
      check = v: base.check v && v != [];
      merge = loc: defs: let
        merged = base.merge loc defs;
      in
        if merged == []
        then throw "The option '${showLoc loc}' must be a non-empty list, but is empty."
        else merged;
    };

  ## # Type
  ## `type -> type`
  attrsOf = attrsOfWith false;

  ## Keeps syntactically declared keys while resolving their conditions only
  ## when an individual value is demanded. This supports sibling submodules
  ## whose conditional definitions refer to each other's evaluated values.
  lazyAttrsOf = elemType:
    if elemType ? _submodule
    then attrsOfWith true elemType
    else throw "lazyAttrsOf requires a submodule element type";

  ## # Type
  ## `type -> type`
  nullOr = elemType: {
    _nestedType = elemType;
    name = "nullOr(${elemType.name})";
    description = "${elemType.description} or null";
    check = v: v == null || elemType.check v;
    # A nullable structural value still merges its non-null definitions at
    # nested option boundaries. Preserve their priorities for the inner type.
    mergeProvenanceByKey = elemType.mergeProvenanceByKey or false;
    merge = loc: defs: let
      structural = elemType.mergeProvenanceByKey or false;
      minPriority =
        builtins.foldl' (
          priority: def:
            if (def._priority or 100) < priority
            then def._priority or 100
            else priority
        )
        9999
        defs;
      winningDefs = builtins.filter (def: (def._priority or 100) == minPriority) defs;
      winningNull = builtins.any (def: def.value == null) winningDefs;
      winningValue = builtins.any (def: def.value != null) winningDefs;
      nonNullDefs = builtins.filter (def: def.value != null) defs;
    in
      if winningNull && winningValue
      then throw "The option '${showLoc loc}' has conflicting null and non-null definitions: ${showDefs winningDefs}"
      else if winningNull
      then null
      else if structural
      then elemType.merge loc nonNullDefs
      else elemType.merge loc winningDefs;
    _aosDocType = {
      kind = "nullable";
      value =
        elemType._aosDocType
        or {
          kind = "opaque";
          signature = elemType.description;
        };
    };
  };

  ## # Type
  ## `type -> type -> type`
  either = type1: type2: {
    _alternativeTypes = [type1 type2];
    name = "either(${type1.name},${type2.name})";
    description = "${type1.description} or ${type2.description}";
    check = v: type1.check v || type2.check v;
    merge = loc: defs: let
      val = lastValue loc defs;
      lastDef = builtins.elemAt defs (builtins.length defs - 1);
    in
      if type1.check val
      then type1.merge loc [lastDef]
      else if type2.check val
      then type2.merge loc [lastDef]
      else throw "The option '${showLoc loc}' does not match either ${type1.name} or ${type2.name}.";
    _aosDocType = {
      kind = "one-of";
      alternatives = builtins.map (
        type:
          type._aosDocType
          or {
            kind = "opaque";
            signature = type.description;
          }
      ) [type1 type2];
    };
  };

  ## # Type
  ## `[type] -> type`
  oneOf = types: {
    _alternativeTypes = types;
    name = "oneOf(${builtins.concatStringsSep "," (builtins.map (t: t.name) types)})";
    description = "one of ${builtins.concatStringsSep ", " (builtins.map (t: t.description) types)}";
    check = v: builtins.any (t: t.check v) types;
    merge = loc: defs: let
      val = lastValue loc defs;
      lastDef = builtins.elemAt defs (builtins.length defs - 1);
      matchingType =
        builtins.foldl' (
          acc: t:
            if acc != null
            then acc
            else if t.check val
            then t
            else null
        )
        null
        types;
    in
      if matchingType != null
      then matchingType.merge loc [lastDef]
      else throw "The option '${showLoc loc}' does not match any of the expected types.";
    _aosDocType = {
      kind = "one-of";
      alternatives =
        builtins.map (
          type:
            type._aosDocType
            or {
              kind = "opaque";
              signature = type.description;
            }
        )
        types;
    };
  };

  ## A record union whose discriminator is merged before its selected module.
  ## Each variant remains a normal mergeable option type. Definitions may
  ## supply different fields, but conflicting discriminator values are errors.
  taggedUnion = tag: variants: {
    name = "taggedUnion(${tag})";
    description = "record selected by '${tag}'";
    mergeProvenanceByKey = true;
    _variantTypes = variants;
    check = value:
      builtins.isAttrs value
      && builtins.hasAttr tag value
      && builtins.isString value.${tag}
      && builtins.hasAttr value.${tag} variants
      && variants.${value.${tag}}.check value;
    merge = loc: definitions: let
      active = peelProperties definitions;
      tagDefinitions = dischargeProperties (builtins.concatMap (definition:
        if builtins.isAttrs definition.value && builtins.hasAttr tag definition.value
        then [(definition // {value = definition.value.${tag};})]
        else [])
      active);
      selected = mergeEqualOption (loc ++ [tag]) tagDefinitions;
    in
      if !(builtins.isString selected && builtins.hasAttr selected variants)
      then throw "The option '${showLoc loc}' has an unknown '${tag}' variant."
      else variants.${selected}.merge loc active;
    _aosDocType = {
      kind = "tagged-union";
      inherit tag;
      variants = builtins.mapAttrs (_: type: type._aosDocType) variants;
    };
  };
}
