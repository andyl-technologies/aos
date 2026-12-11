##! lib/types/primitives.nix — Scalar, string, path, enum, and opaque option types.
{merge}: let
  inherit (merge) lastValue showLoc addCheck uniq;
in rec {
  ## # Primitive types

  bool = {
    name = "bool";
    description = "boolean";
    check = builtins.isBool;
    merge = _loc: defs: let
      val = builtins.elemAt defs (builtins.length defs - 1);
    in
      val.value;
    _aosDocType = {kind = "bool";};
  };

  int = {
    name = "int";
    description = "signed integer";
    check = builtins.isInt;
    merge = lastValue;
    _aosDocType = {
      kind = "integer";
      min = null;
      max = null;
    };
  };

  ## Signed integer refinements with bounds retained across the runtime boundary.
  ## Unlike arbitrary predicates, both Nix and the portable validator can check these.
  ints = rec {
    between = minimum: maximum:
      if !builtins.isInt minimum || !builtins.isInt maximum || minimum > maximum
      then throw "types.ints.between requires ordered integer bounds"
      else
        (addCheck int (value: value >= minimum && value <= maximum))
        // {
          name = "intBetween";
          description = "integer between ${toString minimum} and ${toString maximum}";
          _portable = true;
          _aosDocType = {
            kind = "integer";
            min = minimum;
            max = maximum;
          };
        };
    unsigned = between 0 9223372036854775807;
    positive = between 1 9223372036854775807;
  };

  float = {
    name = "float";
    description = "floating point number";
    check = builtins.isFloat;
    merge = lastValue;
    _aosDocType = {
      kind = "opaque";
      signature = "floating point number";
    };
  };

  str = {
    name = "str";
    description = "string";
    check = builtins.isString;
    merge = lastValue;
    _aosDocType = {
      kind = "string";
      pattern = null;
      max_length = null;
    };
  };

  # lines — concatenates multiple string definitions with newlines
  lines = {
    name = "lines";
    description = "strings concatenated with newlines";
    check = builtins.isString;
    merge = _loc: defs: builtins.concatStringsSep "\n" (builtins.map (d: d.value) defs);
    _aosDocType = str._aosDocType;
  };

  nonEmptyStr = {
    name = "nonEmptyStr";
    description = "non-empty string";
    check = v: builtins.isString v && builtins.stringLength v > 0;
    merge = loc: defs: let
      val = lastValue loc defs;
    in
      if builtins.stringLength val == 0
      then throw "The option '${showLoc loc}' must be a non-empty string, but is empty."
      else val;
    _aosDocType = str._aosDocType;
    _refinementConstraints = [
      {
        kind = "minimum-size";
        minimum = 1;
      }
    ];
  };

  ## Single-line string: any string that does not contain an embedded
  ## newline. Used for systemd unit Description= fields.
  singleLineStr = {
    name = "singleLineStr";
    description = "single-line string";
    check = v: builtins.isString v && builtins.match ".*\n.*" v == null;
    merge = loc: defs: let
      val = lastValue loc defs;
    in
      if builtins.match ".*\n.*" val != null
      then throw "The option '${showLoc loc}' must be a single-line string (no embedded newlines)."
      else val;
    _aosDocType = str._aosDocType;
    _refinementConstraints = [
      {
        kind = "string-excludes";
        classes = ["line-feed"];
      }
    ];
  };

  ## Bounds UTF-8 bytes and optionally checks a whole-string pattern.
  strWith = {
    maxLength,
    pattern ? null,
  }: let
    base =
      if pattern == null
      then str
      else strMatching pattern;
  in
    assert builtins.isInt maxLength && maxLength > 0;
      (addCheck base (value: builtins.stringLength value <= maxLength))
      // {
        _portable = true;
        _aosDocType = base._aosDocType // {max_length = maxLength;};
      };

  ## A string that matches a regular expression (POSIX ERE).
  ## # Type
  ## `string -> type`
  strMatching = regex: {
    name = "strMatching";
    description = "string matching ${regex}";
    check = v: builtins.isString v && builtins.match regex v != null;
    merge = loc: defs: let
      val = lastValue loc defs;
    in
      if !builtins.isString val
      then throw "The option '${showLoc loc}' must be a string matching '${regex}'."
      else if builtins.match regex val == null
      then throw "The option '${showLoc loc}' must match the regex '${regex}' but is '${val}'."
      else val;
    _aosDocType = {
      kind = "string";
      pattern = regex;
      max_length = null;
    };
  };

  ## A comma-separated string. Multiple definitions concatenate with
  ## commas. Used for mount option lists.
  commas = {
    name = "commas";
    description = "comma-separated string";
    check = builtins.isString;
    merge = _loc: defs: builtins.concatStringsSep "," (builtins.map (d: d.value) defs);
    _aosDocType = str._aosDocType;
  };

  path = {
    name = "path";
    description = "path";
    check = v: builtins.isPath v || (builtins.isString v && builtins.substring 0 1 v == "/");
    merge = lastValue;
    _aosDocType = {kind = "path";};
  };

  ## A path that is known to live inside the Nix store. Matches nixpkgs'
  ## `types.pathInStore` — used to harden options that should never
  ## reference /etc, /home, or other host paths (since AOS is a
  ## hermetic, image-based distribution those paths don't exist on the
  ## target anyway, and accidentally embedding them in the closure
  ## leaks non-store references).
  ##
  ## The check accepts both Nix path values and strings that begin
  ## with `/nix/store/`. It does NOT validate that the referenced
  ## store path exists (that's a build-time concern, not an
  ## eval-time one).
  pathInStore = {
    name = "pathInStore";
    description = "path inside the Nix store";
    check = v:
      (builtins.isPath v || builtins.isString v)
      && builtins.match "/nix/store/[^/]+(/.*)?" (builtins.toString v) != null;
    merge = lastValue;
    _aosDocType = {kind = "path";};
  };

  package = {
    name = "package";
    description = "package (derivation)";
    check = v: builtins.isAttrs v && (v ? outPath || v ? drvPath || v ? type && v.type == "derivation");
    merge = lastValue;
    _aosDocType = {
      kind = "opaque";
      signature = "package (derivation)";
    };
  };

  attrs = {
    name = "attrs";
    description = "attribute set";
    check = builtins.isAttrs;
    merge = _loc: defs: builtins.foldl' (acc: def: acc // def.value) {} defs;
  };

  ## A value that is itself a type (an attrset carrying `check` and
  ## `merge` functions). Used as the declared type of
  ## `_module.freeformType` so the option system can hold a type value
  ## without treating its internal fields as generic config.
  ##
  ## Last-writer-wins merge matches how submodule options with
  ## identical option names resolve in the outer engine — if two base
  ## modules both set `freeformType`, the later definition wins.
  optionType = {
    name = "optionType";
    description = "module option type";
    check = v: builtins.isAttrs v && v ? check && v ? merge;
    merge = lastValue;
  };

  anything = {
    name = "anything";
    description = "any value";
    check = _: true;
    merge = _loc: defs: let
      last = builtins.elemAt defs (builtins.length defs - 1);
    in
      # If all defs are attrsets, merge them; otherwise last wins.
      if builtins.all (d: builtins.isAttrs d.value) defs
      then builtins.foldl' (acc: def: acc // def.value) {} defs
      else if builtins.all (d: builtins.isList d.value) defs
      then builtins.concatLists (builtins.map (d: d.value) defs)
      else last.value;
  };

  ## An opaque function with one authoritative definition whose result is
  ## checked through the supplied result type.
  ## # Type
  ## `type -> type`
  functionTo = resultType: {
    name = "functionTo(${resultType.name})";
    description = "function returning ${resultType.description}";
    check = builtins.isFunction;
    merge = loc: defs:
      if builtins.length defs != 1
      then throw "The option '${showLoc loc}' must have one authoritative function definition."
      else let
        definition = builtins.head defs;
      in
        argument: let
          result = definition.value argument;
        in
          if resultType.check result
          then result
          else throw "The function at option '${showLoc loc}' returned a value outside ${resultType.description}.";
    _aosDocType = {
      kind = "opaque";
      signature = "function returning ${resultType.description}";
    };
  };

  ## # Type
  ## `[a] -> type`
  enum = allowedValues: {
    name = "enum";
    description = "one of ${builtins.toJSON allowedValues}";
    check = v: builtins.any (a: a == v) allowedValues;
    merge = loc: defs: let
      val = lastValue loc defs;
    in
      if builtins.any (a: a == val) allowedValues
      then val
      else throw "The option '${showLoc loc}' must be one of ${builtins.toJSON allowedValues}, but is '${builtins.toJSON val}'.";
    _aosDocType =
      if builtins.all builtins.isString allowedValues
      then {
        kind = "enum";
        values =
          builtins.map (value: {
            inherit value;
          })
          allowedValues;
      }
      else if builtins.all builtins.isBool allowedValues
      then
        if builtins.all (value: value == builtins.head allowedValues) allowedValues
        then {
          kind = "refined";
          value = {kind = "bool";};
          constraints = [
            {
              kind = "boolean-value";
              value = builtins.head allowedValues;
            }
          ];
        }
        else {kind = "bool";}
      else {
        kind = "opaque";
        signature = "one of ${builtins.toJSON allowedValues}";
      };
  };

  ## A conflict-rejecting enumerated scalar: `uniq (enum values)`.
  ##
  ## This is the canonical merge for an **owned shared scalar** on a
  ## shared root — e.g. `firewall.forwardPolicy = uniqEnum [ "accept" "drop" ]`.
  ## `enum` constrains the value set; `uniq` makes two *disagreeing* equal-
  ## priority definitions a loud eval error ("conflicting definitions … must
  ## have a unique value") rather than silent last-wins, so a genuine
  ## disagreement between packages is resolved only by an explicit priority
  ## bump — legitimately the operator at tier 75. Two *agreeing* definitions
  ## (same value) merge cleanly. Equivalent to `uniq (enum values)`; provided
  ## as a named helper so owners declare the pattern at a glance.
  ##
  ## # Type
  ## `[a] -> type`
  uniqEnum = values: uniq (enum values);
}
