##! lib/attrsets.nix — Attribute set utility functions
##!
##! Functions for manipulating Nix attribute sets (dictionaries).
rec {
  ## # Accessors

  ## # Type
  ## `attrset -> [string]`
  attrNames = builtins.attrNames;

  ## # Type
  ## `attrset -> [a]`
  attrValues = builtins.attrValues;

  ## # Construction

  ## Create a name-value pair suitable for listToAttrs.
  ## # Type
  ## `string -> a -> { name :: string; value :: a; }`
  nameValuePair = name: value: {inherit name value;};

  ## # Type
  ## `[{ name :: string; value :: a; }] -> attrset`
  listToAttrs = builtins.listToAttrs;

  ## Generate an attrset from a list of names and a function.
  ##
  ## `genAttrs ["a" "b"] (n: n + "!") == { a = "a!"; b = "b!"; }`
  ## # Type
  ## `[string] -> (string -> a) -> attrset`
  genAttrs = names: f:
    builtins.listToAttrs (
      builtins.map (name: {
        inherit name;
        value = f name;
      })
      names
    );

  ## Return the attrset if condition is true, otherwise empty.
  ## # Type
  ## `bool -> attrset -> attrset`
  optionalAttrs = cond: attrs:
    if cond
    then attrs
    else {};

  ## # Mapping

  ## # Type
  ## `(string -> a -> b) -> attrset -> attrset`
  mapAttrs = builtins.mapAttrs;

  ## Map over an attrset and collect results into a list.
  ## # Type
  ## `(string -> a -> b) -> attrset -> [b]`
  mapAttrsToList = f: attrs: builtins.map (name: f name attrs.${name}) (builtins.attrNames attrs);

  ## Map over attrs, allowing renaming of keys.
  ## # Type
  ## `(string -> a -> { name :: string; value :: b; }) -> attrset -> attrset`
  mapAttrs' = f: attrs: builtins.listToAttrs (mapAttrsToList f attrs);

  ## # Filtering

  ## Keep only attributes satisfying the predicate.
  ## # Type
  ## `(string -> a -> bool) -> attrset -> attrset`
  filterAttrs = pred: attrs:
    builtins.listToAttrs (
      builtins.filter (pair: pred pair.name pair.value) (mapAttrsToList nameValuePair attrs)
    );

  ## # Merging

  ## Deep merge two attrsets. Values in the second override the first.
  ## Recursion occurs only when both sides are attrsets (and not derivations).
  ## # Type
  ## `attrset -> attrset -> attrset`
  recursiveUpdate = lhs: rhs: let
    lhsNames = builtins.attrNames lhs;
    rhsNames = builtins.attrNames rhs;
    allNames = let
      combined = lhsNames ++ rhsNames;
      go = acc: remaining:
        if remaining == []
        then acc
        else let
          h = builtins.elemAt remaining 0;
          t = builtins.genList (i: builtins.elemAt remaining (i + 1)) (builtins.length remaining - 1);
        in
          if builtins.any (x: x == h) acc
          then go acc t
          else go (acc ++ [h]) t;
    in
      go [] combined;
  in
    builtins.listToAttrs (
      builtins.map (
        name: let
          lhsHas = builtins.hasAttr name lhs;
          rhsHas = builtins.hasAttr name rhs;
          lhsVal = lhs.${name} or null;
          rhsVal = rhs.${name} or null;
        in {
          inherit name;
          value =
            if lhsHas && rhsHas
            then
              if builtins.isAttrs lhsVal && builtins.isAttrs rhsVal && !(lhsVal ? outPath) && !(rhsVal ? outPath)
              then recursiveUpdate lhsVal rhsVal
              else rhsVal
            else if rhsHas
            then rhsVal
            else lhsVal;
        }
      )
      allNames
    );

  ## # Extraction

  ## Recursively collect leaf values satisfying a predicate from a nested attrset.
  ## # Type
  ## `(a -> bool) -> attrset -> [a]`
  collect = pred: attrs:
    if pred attrs
    then [attrs]
    else if builtins.isAttrs attrs
    then builtins.concatLists (builtins.map (name: collect pred attrs.${name}) (builtins.attrNames attrs))
    else [];

  ## # Lookup

  ## Look up a nested attribute by a path of key names, with a default.
  ## # Type
  ## `[string] -> a -> attrset -> a`
  attrByPath = path: default: attrs: let
    go = remaining: current:
      if remaining == []
      then current
      else let
        h = builtins.elemAt remaining 0;
        t = builtins.genList (i: builtins.elemAt remaining (i + 1)) (builtins.length remaining - 1);
      in
        if builtins.isAttrs current && builtins.hasAttr h current
        then go t current.${h}
        else default;
  in
    go path attrs;

  ## Create a nested attrset with a single leaf value at the given path.
  ##
  ## `setAttrByPath ["a" "b" "c"] 42 == { a = { b = { c = 42; }; }; }`
  ## # Type
  ## `[string] -> a -> attrset`
  setAttrByPath = path: value: let
    len = builtins.length path;
    go = i:
      if i >= len
      then value
      else {${builtins.elemAt path i} = go (i + 1);};
  in
    if len == 0
    then value
    else go 0;
}
