##! lib/types/modules.nix — Submodule, deferred module, and deferred effect option types.
{
  merge,
  evalSubmodule,
  projectOptionType,
}: let
  inherit (merge) showLoc deepMergeSub mergeEqualOption;
in rec {
  ## A submodule type: a typed attrset of options declared in a nested
  ## module. When `evalSubmodule` is available (i.e. after bootstrap), the
  ## merge function delegates to it and the submodule is evaluated with
  ## full nixpkgs semantics — defaults from nested mkOption fire, `mkIf`
  ## / `mkMerge` / `mkDefault` / `mkForce` inside the submodule take
  ## effect, and per-option type checking runs. The submodule argument
  ## may be a single module (attrset or function) or a list of modules,
  ## matching nixpkgs' calling convention.
  ##
  ## When `evalSubmodule` is null (bootstrap phase, before the modules
  ## engine has been constructed), falls back to a permissive deep merge
  ## — enough to get lib/default.nix's fixpoint wire-up off the ground
  ## and nothing more.
  ## # Type
  ## `(module | [module]) -> type`
  submodule = moduleArgs: {
    name = "submodule";
    description = "submodule";
    # A submodule is a structural container. Keep all active outer
    # definitions so resolver priority is applied independently to its nested
    # leaves; filtering the container at priority 75 would erase unrelated
    # package fields whenever host.nix overrides one sibling.
    mergeProvenanceByKey = true;
    check = builtins.isAttrs;
    merge = loc: defs:
      builtins.removeAttrs (
        if evalSubmodule != null
        then evalSubmodule moduleArgs loc defs
        else builtins.foldl' (acc: def: deepMergeSub acc def.value) {} defs
      ) ["_module"];
    _submodule = moduleArgs;
    _aosDocType = {
      kind = "submodule";
      fields = {};
      open = true;
    };
  };

  ## A module held as an option value for a later nested evaluation. It does
  ## not evaluate the module here; the consumer supplies its fixed-point
  ## context when it constructs the submodule type.
  deferredModule = {
    name = "deferredModule";
    description = "module evaluated by a later module fixed point";
    check = value:
      builtins.isFunction value
      || builtins.isPath value
      || (builtins.isAttrs value && !(value ? _type));
    merge = loc: defs:
      if
        builtins.all (definition:
          builtins.isFunction definition.value
          || builtins.isPath definition.value
          || (builtins.isAttrs definition.value && !(definition.value ? _type)))
        defs
      then
        if builtins.length defs == 1
        then (builtins.head defs).value
        else {imports = builtins.map (definition: definition.value) defs;}
      else throw "The option '${showLoc loc}' must contain module values.";
    _aosDocType = {
      kind = "opaque";
      signature = "deferred module";
    };
  };

  ## An output reference denotes a value available only during activation.
  ## Its schema travels with it so inputs can reject incompatible references
  ## during module evaluation without demanding the producer's execution.
  effectOutput = {
    name = "effectOutput";
    description = "typed deferred effect output";
    check = value:
      builtins.isAttrs value
      && builtins.attrNames value == ["_type" "identity" "output" "schema"]
      && value._type == "aos-effect-output"
      && builtins.isList value.identity
      && builtins.length value.identity >= 3
      && builtins.all builtins.isString value.identity
      && builtins.isString value.output
      && builtins.isAttrs value.schema;
    merge = mergeEqualOption;
  };

  ## Accepts an ordinary value or a deferred output of the same declared type.
  ## This wraps an option type; it does not construct graph expressions.
  deferred = valueType: {
    _nestedType = valueType;
    _deferred = true;
    name = "deferred(${valueType.name})";
    description = "${valueType.description} or its deferred result";
    check = value:
      if builtins.isAttrs value && (value._type or null) == "aos-effect-output"
      then effectOutput.check value && value.schema == projectOptionType valueType
      else valueType.check value;
    merge = loc: definitions:
      if
        builtins.any (definition:
          builtins.isAttrs definition.value
          && (definition.value._type or null) == "aos-effect-output")
        definitions
      then mergeEqualOption loc definitions
      else valueType.merge loc definitions;
    _aosDocType = valueType._aosDocType;
  };
}
