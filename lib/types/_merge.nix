##! lib/types/_merge.nix — Shared option-definition merging, property peeling, and type combinators.
let
  # Take the last definition's value (last-writer-wins semantics).
  lastValue = _loc: defs: let
    last = builtins.elemAt defs (builtins.length defs - 1);
  in
    last.value;

  # Format an option location for error messages.
  showLoc = loc: builtins.concatStringsSep "." loc;

  # Show the source file and value of a definition.
  showDef = def: "${builtins.toJSON def.value} (defined in ${def.file})";

  # Show all definitions.
  showDefs = defs: builtins.concatStringsSep ", " (builtins.map showDef defs);

  # Check if a value is an order marker.
  isOrder = v: builtins.isAttrs v && v ? _type && v._type == "order";

  # Check if a value is an override (mkDefault / mkForce / mkOverride) marker,
  # matching the convention used by lib/modules.nix.
  isOverride = v: builtins.isAttrs v && v ? _type && v._type == "override";

  # Check if a value is an `mkIf` conditional marker.
  isMkIf = v: builtins.isAttrs v && v ? _type && v._type == "if";

  # Check if a value is an `mkMerge` marker.
  isMkMerge = v: builtins.isAttrs v && v ? _type && v._type == "merge";

  # Recursively peel mkIf / mkMerge / override markers off a single def value,
  # accumulating priority and conditions as we go. Returns a list of sub-defs
  # (one mkMerge can produce multiple). Each sub-def has the shape
  # `{ file; value; _priority; _condition; }` where `_condition` is the logical
  # AND of every mkIf condition seen along the way, and `_priority` is the
  # innermost override priority (default 100).
  #
  # This is the sub-attribute equivalent of what `lib/modules.nix`'s
  # `collectDefsAtPath` + `activeDefs` + `unwrappedDefs` pipeline does at the
  # option level. Without it, nested patterns like
  #     `serviceConfig.ExecStart = lib.mkDefault "…";`
  # or
  #     `environment.PATH = lib.mkIf (path != []) "…";`
  # inside a submodule's `config` block would leak the raw marker into the
  # final value and crash the type's merge function.
  peelDef = def: condition: priority: value:
    if isOverride value
    then peelDef def condition value._priority value._value
    else if isMkIf value
    then peelDef def (condition && value._condition) priority value._value
    else if isMkMerge value
    then builtins.concatLists (builtins.map (v: peelDef def condition priority v) value._values)
    else [
      (def
        // {
          inherit value;
          _priority = priority;
          _condition = condition;
        })
    ];

  # Peel property wrappers while retaining guards for nested module evaluation.
  deferredProperties = defs:
    builtins.concatLists (
      builtins.map (d: peelDef d (d._condition or (d.condition or true)) (d._priority or 100) d.value) defs
    );

  peelProperties = defs: builtins.filter (d: d._condition) (deferredProperties defs);

  dischargeProperties = defs: let
    active = peelProperties defs;
    minPriority =
      builtins.foldl' (
        acc: d:
          if d._priority < acc
          then d._priority
          else acc
      )
      9999
      active;
  in
    builtins.filter (d: d._priority == minPriority) active;

  # Deep merge two attrsets (used as the submodule bootstrap fallback and as
  # the final deep-merge step for submodule definitions).
  deepMergeSub = lhs: rhs:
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
            then deepMergeSub lhs.${name} rhs.${name}
            else if rHas
            then rhs.${name}
            else lhs.${name};
        })
        allNames
      )
    else rhs;

  ## # Type construction helpers
  ##
  ## These are not types themselves; they help build custom types that
  ## plug into the merge pipeline. Exposed so ported nixpkgs code that
  ## uses `lib.mkOptionType` / `lib.mergeEqualOption` keeps working.

  ## Build a type from its fields. Missing fields get sensible defaults:
  ##   description defaults to `name`
  ##   check defaults to `_: true` (accepts anything)
  ##   merge defaults to `lastValue`
  ## # Type
  ## `{ name, description?, check?, merge?, ... } -> type`
  mkOptionType = {
    name,
    description ? name,
    check ? (_: true),
    merge ? lastValue,
    aosDocType ? {
      kind = "opaque";
      signature = description;
    },
    ...
  }: {
    inherit name description check merge;
    _aosDocType = aosDocType;
  };

  ## Adds portable value constraints without changing the underlying module merge.
  refined = {
    type,
    constraints,
  }: let
    predicates = import ./constraints.nix;
    checked = builtins.map predicates.validate constraints;
  in
    type
    // {
      _refinementConstraints = (type._refinementConstraints or []) ++ checked;
      merge = loc: defs: let
        value = type.merge loc defs;
      in
        if builtins.deepSeq checked (predicates.check checked value)
        then value
        else throw "Option '${showLoc loc}' violates its portable refinement constraints.";
    };

  ## Merge function that insists all definitions agree. Used by ported
  ## nixpkgs code (`systemd-unit-options.nix`'s `unitOption` type) as the
  ## fallback merge when definitions are not lists.
  ## # Type
  ## `loc -> [def] -> a`
  mergeEqualOption = loc: defs:
    if defs == []
    then throw "mergeEqualOption: no definitions for option '${showLoc loc}'"
    else let
      first = (builtins.head defs).value;
      allEqual = builtins.all (d: d.value == first) defs;
    in
      if allEqual
      then first
      else throw "The option '${showLoc loc}' has conflicting definitions: ${showDefs defs}";

  ## Wrap a type with an additional check predicate. The inner type's
  ## check runs first, then the extra check. Ported nixpkgs code uses
  ## this to attach systemd-specific service validation (`checkService`)
  ## to an `attrsOf unitOption` type.
  ## # Type
  ## `type -> (a -> bool) -> type`
  addCheck = type: check:
    type
    // {
      _portable = false;
      check = v: type.check v && check v;
      # The module engine delegates validation to merge. Retain the extra
      # predicate there as well, including when this type is nested in a list
      # or submodule or its value comes from an option default.
      merge = loc: defs: let
        value = type.merge loc defs;
      in
        if type.check value && check value
        then value
        else throw "The option '${showLoc loc}' does not satisfy its type's additional check.";
    };

  ## # Type
  ## `type -> type`
  uniq = elemType: {
    _projectionType = elemType;
    name = "uniq(${elemType.name})";
    description = "unique ${elemType.description}";
    check = elemType.check;
    merge = loc: defs: let
      first = builtins.elemAt defs 0;
      allSame = builtins.all (d: d.value == first.value) defs;
    in
      # Delegate the agreed value through the inner type's own merge so its
      # validity check fires (e.g. `enum` rejects an out-of-set value). AOS has
      # no engine-level `type.check` enforcement — each type validates inside its
      # `merge` — so returning the bare `.value` here would silently discard the
      # element type's constraint. `uniq` only adds the conflict-on-disagreement
      # rule; it must not bypass the element type.
      if allSame
      then elemType.merge loc [first]
      else throw "The option '${showLoc loc}' has conflicting definitions. It must have a unique value.";
    _aosDocType =
      elemType._aosDocType
      or {
        kind = "opaque";
        signature = elemType.description;
      };
  };
in {
  inherit
    lastValue
    showLoc
    showDef
    showDefs
    isOrder
    isOverride
    isMkIf
    isMkMerge
    peelDef
    deferredProperties
    peelProperties
    dischargeProperties
    deepMergeSub
    mkOptionType
    refined
    mergeEqualOption
    addCheck
    uniq
    ;
}
