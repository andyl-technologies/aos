##! lib/modules/documentation.nix — Declaration-only option documentation extraction.
let
  # Documentation extraction is declaration-only and must never turn a lazy
  # default into a build, store reference, secret, or evaluator effect. This
  # closed normalizer admits only bounded JSON-shaped values. `tryEval` at the
  # call site converts every unsafe or unforceable value into an omitted
  # default/example while `defaultText` remains available as human text.
  normalizeDocumentationLiteral = depth: value:
    if depth > 32
    then throw "documentation literal nesting exceeds 32"
    else if value == null || builtins.isBool value || builtins.isInt value
    then value
    else if builtins.isString value
    then
      if builtins.hasContext value || builtins.match ".*/nix/store/.*" value != null
      then throw "documentation literal contains Nix store context"
      else value
    else if builtins.isList value
    then builtins.map (normalizeDocumentationLiteral (depth + 1)) value
    else if
      builtins.isAttrs value
      && !((value.type or null) == "derivation")
      && !(value ? _type)
    then builtins.mapAttrs (_: normalizeDocumentationLiteral (depth + 1)) value
    else throw "documentation literal is not closed JSON data";

  documentedLiteral = value: let
    evaluated = builtins.tryEval (builtins.deepSeq (normalizeDocumentationLiteral 0 value) (normalizeDocumentationLiteral 0 value));
  in
    if evaluated.success
    then {
      kind = "literal";
      value = evaluated.value;
    }
    else null;

  documentedText = value:
    if
      builtins.isString value
      && !builtins.hasContext value
      && builtins.match ".*/nix/store/.*" value == null
    then {
      kind = "text";
      text = value;
    }
    else null;

  documentedExample = value:
    if
      builtins.isAttrs value
      && (value._type or null) == "literalExpression"
      && builtins.isString (value.text or null)
      && !builtins.hasContext value.text
    then {
      kind = "text";
      inherit (value) text;
    }
    else documentedLiteral value;

  provenanceForOwner = owner:
    if owner == "@base" || owner == "@host"
    then owner
    else "package:${owner}";

  getPath = path: attrs:
    builtins.foldl' (
      acc: key:
        if builtins.isAttrs acc && builtins.hasAttr key acc
        then acc.${key}
        else null
    )
    attrs
    path;

  # Plain attrset submodules cannot vary their declared options by `name`
  # unless they import a module that can (for example a function, path, or
  # merged `types.deferredModule` represented as `{ imports = [...]; }`).
  submoduleMayDependOnName = optionType: let
    mayDepend = depth: module:
      if depth >= 16
      then true
      else if builtins.isFunction module || builtins.isPath module || builtins.isString module
      then true
      else if builtins.isList module
      then builtins.any (mayDepend (depth + 1)) module
      else if builtins.isAttrs module && module ? imports && builtins.isList module.imports
      then builtins.any (mayDepend (depth + 1)) module.imports
      else false;
    raw = optionType._submodule or null;
    modules =
      if raw == null
      then []
      else if builtins.isAttrs raw && raw ? _aosOriginRecords
      then builtins.map (record: record.module) raw._aosOriginRecords
      else if builtins.isList raw
      then raw
      else [raw];
  in
    builtins.any (mayDepend 0) modules;

  # Single-declaration submodules bypass `mergeOptionDeclarations` and carry
  # no `_aosOriginRecords`. Attach the declaring option's provenance so nested
  # declarations keep their true package or environment owner.
  withOriginProvenance = provenance: file: optionType: let
    raw = optionType._submodule;
  in
    if builtins.isAttrs raw && raw ? _aosOriginRecords
    then optionType
    else
      optionType
      // {
        _submodule = {
          _aosOriginRecords =
            builtins.map (module: {
              inherit module provenance file;
            }) (
              if builtins.isList raw
              then raw
              else [raw]
            );
        };
      };

  conditionActive = cond: let
    evaluated = builtins.tryEval (builtins.isBool cond && cond);
  in
    evaluated.success && evaluated.value;

  # Report whether a single per-key definition of a non-lazy `attrsOf` option
  # has at least one active branch, without crashing on unforceable guards.
  definitionIsActive = value: let
    evaluated = builtins.tryEval (
      if builtins.isAttrs value && (value._type or null) == "override"
      then {
        kind = "override";
        inner = value._value;
      }
      else if builtins.isAttrs value && (value._type or null) == "merge"
      then {
        kind = "merge";
        inner = value._values;
      }
      else if builtins.isAttrs value && (value._type or null) == "if"
      then {
        kind = "if";
        cond = value._condition;
        inner = value._value;
      }
      else {kind = "leaf";}
    );
  in
    if !evaluated.success
    then false
    else if evaluated.value.kind == "override"
    then definitionIsActive evaluated.value.inner
    else if evaluated.value.kind == "merge"
    then builtins.any definitionIsActive evaluated.value.inner
    else if evaluated.value.kind == "if"
    then conditionActive evaluated.value.cond && definitionIsActive evaluated.value.inner
    else true;

  # Unwrap module property markers (`mkOverride`, `mkMerge`, `mkIf`) from raw
  # option definitions to collect child definitions per concrete attribute key.
  # For `lazyAttrsOf`, keys are discovered without forcing `mkIf` conditions
  # (matching `deferredProperties`). For non-lazy `attrsOf`, inactive or
  # unforceable `mkIf` guards (both outer and per-key) are skipped cleanly so
  # declaration-only extraction never fails on unset options.
  peelAttrDefinitions = lazy: defs: let
    activeDefs =
      if lazy
      then defs
      else builtins.filter (def: !(def ? condition) || conditionActive def.condition) defs;
    peelValue = def: value: let
      evaluated = builtins.tryEval (
        if builtins.isAttrs value && (value._type or null) == "override"
        then {
          kind = "override";
          inner = value._value;
        }
        else if builtins.isAttrs value && (value._type or null) == "merge"
        then {
          kind = "merge";
          inner = value._values;
        }
        else if builtins.isAttrs value && (value._type or null) == "if"
        then {
          kind = "if";
          cond = value._condition;
          inner = value._value;
        }
        else if builtins.isAttrs value && !(value ? _type)
        then {
          kind = "attrs";
          names = builtins.attrNames value;
          attrs = value;
        }
        else {kind = "none";}
      );
    in
      if !evaluated.success
      then []
      else if evaluated.value.kind == "override"
      then peelValue def evaluated.value.inner
      else if evaluated.value.kind == "merge"
      then builtins.concatMap (peelValue def) evaluated.value.inner
      else if evaluated.value.kind == "if"
      then
        if lazy || conditionActive evaluated.value.cond
        then peelValue def evaluated.value.inner
        else []
      else if evaluated.value.kind == "attrs"
      then
        builtins.concatMap (name: let
          childValue = evaluated.value.attrs.${name};
        in
          if lazy || definitionIsActive childValue
          then [
            {
              inherit name;
              def = def // {value = childValue;};
            }
          ]
          else [])
        evaluated.value.names
      else [];
    entries = builtins.concatMap (def: peelValue def def.value) activeDefs;
    grouped = builtins.groupBy (entry: entry.name) entries;
  in
    builtins.mapAttrs (_: items: builtins.map (item: item.def) items) grouped;

  # Descend along a relative option path through raw submodule definitions
  # without forcing `def.condition` or `mkIf` guards. Nested `mkIf` conditions
  # accumulate lazily onto `def.condition` (matching `merge.nix:expandFragment`)
  # so a nested `lazyAttrsOf` stays completely non-forcing while a nested
  # non-lazy `attrsOf` evaluates the accumulated guard under `tryEval`.
  descendDefinitions = relPath: defs: let
    addCondition = def: cond:
      def
      // {
        condition =
          if def ? condition
          then def.condition && cond
          else cond;
      };
    step = segment: currentDefs: let
      peelSegment = def: value: let
        evaluated = builtins.tryEval (
          if builtins.isAttrs value && (value._type or null) == "override"
          then {
            kind = "override";
            inner = value._value;
          }
          else if builtins.isAttrs value && (value._type or null) == "merge"
          then {
            kind = "merge";
            inner = value._values;
          }
          else if builtins.isAttrs value && (value._type or null) == "if"
          then {
            kind = "if";
            cond = value._condition;
            inner = value._value;
          }
          else if builtins.isAttrs value && !(value ? _type) && builtins.hasAttr segment value
          then {
            kind = "hit";
            inner = value.${segment};
          }
          else {kind = "none";}
        );
      in
        if !evaluated.success
        then []
        else if evaluated.value.kind == "override"
        then peelSegment def evaluated.value.inner
        else if evaluated.value.kind == "merge"
        then builtins.concatMap (peelSegment def) evaluated.value.inner
        else if evaluated.value.kind == "if"
        then peelSegment (addCondition def evaluated.value.cond) evaluated.value.inner
        else if evaluated.value.kind == "hit"
        then [(def // {value = evaluated.value.inner;})]
        else [];
    in
      builtins.concatMap (def: peelSegment def def.value) currentDefs;
  in
    builtins.foldl' (acc: segment: step segment acc) defs relPath;

  hasDefinitions = defs: let
    evaluated = builtins.tryEval (defs != []);
  in
    evaluated.success && evaluated.value;

  unwrapNullable = optionType:
    if (optionType._aosDocType.kind or null) == "nullable" && optionType ? _nestedType
    then unwrapNullable optionType._nestedType
    else optionType;

  # Recursively extract concrete named submodule option declarations (such as
  # `aos.services.nginx.*`) that are specific to a configured key rather than
  # already declared on the generic `<name>` submodule schema.
  extractNamedSubmoduleDecls = {
    evalSubmoduleForDocs,
    depth ? 0,
    path,
    optionType,
    provenance,
    file,
    defs,
  }: let
    unwrappedType = unwrapNullable optionType;
    elementType = unwrappedType._elementType or null;
  in
    if evalSubmoduleForDocs == null || depth >= 16
    then []
    else if elementType != null && elementType ? _submodule && submoduleMayDependOnName elementType
    then
      if !(hasDefinitions defs)
      then []
      else let
        lazy = unwrappedType._lazyAttrsOf or false;
        defsByKey = peelAttrDefinitions lazy defs;
        keys = builtins.attrNames defsByKey;
      in
        if keys == []
        then []
        else let
          effectiveElemType = withOriginProvenance provenance file elementType;
          genericDecls =
            builtins.filter (sd: sd.path != [] && builtins.head sd.path != "_module")
            (evalSubmoduleForDocs effectiveElemType (path ++ ["<name>"])).optionDecls;
          genericPathSet = builtins.listToAttrs (builtins.map (sd: {
              name = builtins.toJSON sd.path;
              value = true;
            })
            genericDecls);
          extractKey = key: let
            keyPath = path ++ [key];
            keyResult = evalSubmoduleForDocs effectiveElemType keyPath;
            extraDecls =
              builtins.filter
              (sd: sd.path != [] && builtins.head sd.path != "_module" && !(genericPathSet ? ${builtins.toJSON sd.path}))
              keyResult.optionDecls;
            keyDefs = defsByKey.${key};
          in
            builtins.concatMap (sd: let
              fullPath = keyPath ++ sd.path;
              rebased =
                sd
                // {
                  path = fullPath;
                  pathStr = builtins.concatStringsSep "." fullPath;
                };
              nestedOption = getPath sd.path keyResult.options;
              nested =
                if nestedOption != null && nestedOption ? type
                then
                  extractNamedSubmoduleDecls {
                    inherit evalSubmoduleForDocs;
                    depth = depth + 1;
                    path = fullPath;
                    optionType = nestedOption.type;
                    provenance = provenanceForOwner sd.owner;
                    file = sd.source;
                    defs = descendDefinitions sd.path keyDefs;
                  }
                else [];
            in
              [rebased] ++ nested)
            extraDecls;
        in
          builtins.concatMap extractKey keys
    else if unwrappedType ? _submodule
    then
      if !(hasDefinitions defs)
      then []
      else let
        effectiveSubType = withOriginProvenance provenance file unwrappedType;
        subResult = evalSubmoduleForDocs effectiveSubType path;
        candidateSubDecls = builtins.filter (sd: let
          nestedOption = getPath sd.path subResult.options;
          nestedUnwrapped =
            if nestedOption != null && nestedOption ? type
            then unwrapNullable nestedOption.type
            else null;
          nestedElem =
            if nestedUnwrapped != null
            then nestedUnwrapped._elementType or null
            else null;
        in
          sd.path
          != []
          && builtins.head sd.path != "_module"
          && nestedUnwrapped != null
          && (
            (nestedElem != null && nestedElem ? _submodule && submoduleMayDependOnName nestedElem)
            || nestedUnwrapped ? _submodule
          ))
        subResult.optionDecls;
      in
        builtins.concatMap (sd: let
          nestedOption = getPath sd.path subResult.options;
        in
          extractNamedSubmoduleDecls {
            inherit evalSubmoduleForDocs;
            depth = depth + 1;
            path = path ++ sd.path;
            optionType = nestedOption.type;
            provenance = provenanceForOwner sd.owner;
            file = sd.source;
            defs = descendDefinitions sd.path defs;
          })
        candidateSubDecls
    else [];

  deduplicateAndSortDecls = decls: let
    deduped = builtins.foldl' (acc: decl: let
      key = builtins.toJSON decl.path;
    in
      if acc ? ${key}
      then acc
      else acc // {${key} = decl;}) {}
    decls;
  in
    builtins.sort (left: right: left.path < right.path) (builtins.attrValues deduped);

  buildOptionDecls = {
    optionMap,
    mergedOptions ? {},
    evalSubmoduleForDocs ? null,
    isNoDefault,
    ownerForProvenance,
    lib,
  }: let
    topLevelKeys = builtins.attrNames optionMap;
    baseDecls =
      builtins.map (
        key: let
          decl = optionMap.${key};
          option = decl.option;
          literalDefault =
            if isNoDefault option.default
            then null
            else documentedLiteral option.default;
          textDefault =
            if option.defaultText == null
            then null
            else documentedText option.defaultText;
        in {
          path = decl.path;
          pathStr = key;
          hasDefault = option._hasDefault or false;
          typeSig = option.type.description;
          type =
            builtins.addErrorContext
            "while documenting option '${key}' owned by '${ownerForProvenance (decl.provenance or "@base")}' from '${decl.file}':"
            (let
              schema =
                (import ../type-schema.nix {
                  inherit lib;
                  allowOpaque = true;
                })
                option.type;
            in
              builtins.deepSeq schema schema);
          description =
            if builtins.isString option.description && !builtins.hasContext option.description
            then option.description
            else "";
          default =
            if literalDefault != null
            then literalDefault
            else textDefault;
          example =
            if option.example == null
            then null
            else documentedExample option.example;
          visibility =
            if option.internal or false
            then "internal"
            else if !(option.visible or true)
            then "hidden"
            else "public";
          readOnly = option.readOnly or false;
          extensible = option.extensible or false;
          owner = ownerForProvenance (decl.provenance or "@base");
          deprecated = option.deprecated or null;
          replacement = option.replacement or null;
          source = decl.file;
        }
      )
      topLevelKeys;

    nestedDecls =
      builtins.concatMap (
        key: let
          decl = optionMap.${key};
          defs =
            if mergedOptions ? ${key}
            then mergedOptions.${key}.definitions
            else [];
        in
          if decl.path == [] || builtins.head decl.path == "_module"
          then []
          else
            extractNamedSubmoduleDecls {
              inherit evalSubmoduleForDocs defs;
              inherit (decl) path file;
              optionType = decl.option.type;
              provenance = decl.provenance or "@base";
            }
      )
      topLevelKeys;
  in
    if nestedDecls == []
    then baseDecls
    else deduplicateAndSortDecls (baseDecls ++ nestedDecls);
in {
  inherit
    normalizeDocumentationLiteral
    documentedLiteral
    documentedText
    documentedExample
    buildOptionDecls
    ;
}
