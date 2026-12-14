##! lib/derivations/_outputs.nix — Derivation output, path, propagated-dep, and output-check helpers.
{
  isDerivation,
  artifactLib,
  unique,
}: let
  # ---------------------------------------------------------------------------
  # Derivation output path helpers
  # ---------------------------------------------------------------------------
  ## Return a named output of a derivation. Falls back to the derivation
  ## itself (its default output) when the named output doesn't exist —
  ## lets call sites express intent without forcing every package to
  ## split outputs.
  ## # Type
  ## `string -> (derivation | artifact) -> (derivation | artifact)`
  getOutput = name: drv:
    if (drv._type or null) == "aos-package-artifact"
    then
      artifactLib.value (builtins.removeAttrs (drv
        // {
          path = drv.outputs.${name} or drv.path;
        }) ["_type" "outPath" "__toString" "meta"])
    else assert isDerivation drv; drv.${name} or drv;

  ## Return the "bin" output of a derivation, or the default output if
  ## no `bin` output is declared.
  ## # Type
  ## `derivation -> derivation`
  getBin = drv: getOutput "bin" drv;

  ## Return the "dev" output of a derivation, or the default output if
  ## no `dev` output is declared.
  ## # Type
  ## `derivation -> derivation`
  getDev = drv: getOutput "dev" drv;

  ## Return the absolute path of a named binary inside a derivation. Use
  ## when you want a specific tool rather than the "main" one.
  ## # Type
  ## `(derivation | artifact) -> string -> string`
  getExe' = drv: binName:
    assert isDerivation drv || (drv._type or null) == "aos-package-artifact";
    assert builtins.isString binName; "${getBin drv}/bin/${binName}";

  ## Return the absolute path of a derivation's main binary. Reads
  ## `meta.mainProgram` first, then falls back to `pname`. Throws with a
  ## clear message if neither is set, suggesting how to fix the call site.
  ## # Type
  ## `derivation -> string`
  getExe = drv:
    getExe' drv (
      drv.meta.mainProgram
      or drv.pname
      or (
        throw "lib.getExe: ${drv.name or "unnamed derivation"} has no meta.mainProgram or pname; set meta.mainProgram on the derivation, or use lib.getExe' with an explicit binary name"
      )
    );

  # ---------------------------------------------------------------------------
  # Dependency search path helpers
  # ---------------------------------------------------------------------------

  ## Build a colon-separated `PATH` from derivation `bin` and `sbin` dirs.
  makePath = deps:
    builtins.concatStringsSep ":" (
      builtins.concatLists (
        builtins.map (
          d: let
            p = builtins.toString d;
          in [
            "${p}/bin"
            "${p}/sbin"
          ]
        )
        deps
      )
    );

  ## Build a colon-separated library search path (`<dep>/lib`).
  makeLibPath = deps:
    builtins.concatStringsSep ":" (builtins.map (d: "${builtins.toString d}/lib") deps);

  ## Build a colon-separated include search path (`<dep>/include`).
  makeIncPath = deps:
    builtins.concatStringsSep ":" (builtins.map (d: "${builtins.toString d}/include") deps);

  ## Build `-Wl,-rpath` and `-Wl,-rpath-link` linker flags for runtime libs.
  makeRpathFlags = deps:
    builtins.concatStringsSep " " (
      builtins.map (
        d: "-Wl,-rpath,${builtins.toString d}/lib -Wl,-rpath-link,${builtins.toString d}/lib"
      )
      deps
    );

  # ---------------------------------------------------------------------------
  # Transitive propagated dependency collection
  # ---------------------------------------------------------------------------

  # Given a list of direct deps, recursively collects their propagatedDeps
  # so that PKG_CONFIG_PATH, C_INCLUDE_PATH, etc. include transitive deps.
  collectPropagated = deps: seen: let
    newPropagated = builtins.concatLists (builtins.map (d: d.propagatedDeps or []) deps);
    unseen = builtins.filter (d: !(builtins.elem d seen)) newPropagated;
  in
    if unseen == []
    then seen
    else collectPropagated unseen (seen ++ unseen);

  # ---------------------------------------------------------------------------
  # Per-output reference checks and metadata annotation
  # ---------------------------------------------------------------------------

  mergeAllowed = inherited: perOutput:
    if inherited == null
    then perOutput
    else if perOutput == null
    then inherited
    else builtins.filter (value: builtins.elem value perOutput) inherited;

  resolveOutputChecks = {
    outputs,
    outputChecks,
    allowedRequisites,
    allowedReferences,
    disallowedRequisites,
    disallowedReferences,
  }: let
    mergeOutputCheck = output: let
      packageCheck = outputChecks.${output} or {};
      mergedAllowedRequisites = mergeAllowed allowedRequisites (packageCheck.allowedRequisites or null);
      mergedAllowedReferences = mergeAllowed allowedReferences (packageCheck.allowedReferences or null);
    in
      packageCheck
      // {
        disallowedRequisites = unique (
          disallowedRequisites ++ (packageCheck.disallowedRequisites or [])
        );
        disallowedReferences = unique (
          disallowedReferences ++ (packageCheck.disallowedReferences or [])
        );
      }
      // (
        if mergedAllowedRequisites == null
        then {}
        else {allowedRequisites = mergedAllowedRequisites;}
      )
      // (
        if mergedAllowedReferences == null
        then {}
        else {allowedReferences = mergedAllowedReferences;}
      );
  in
    if outputChecks == null
    then null
    else
      builtins.listToAttrs (
        builtins.map (output: {
          name = output;
          value = mergeOutputCheck output;
        }) (unique (outputs ++ builtins.attrNames outputChecks))
      );

  # Named outputs are fresh derivation attrsets. Preserve the package-level
  # dependency and execution contract when consumers select one directly.
  annotateOutputs = drv: outputs: outputMetadata:
    builtins.listToAttrs (
      builtins.map (output: {
        name = output;
        value = drv.${output} // outputMetadata;
      })
      outputs
    );
in {
  inherit
    getOutput
    getBin
    getDev
    getExe'
    getExe
    makePath
    makeLibPath
    makeIncPath
    makeRpathFlags
    collectPropagated
    resolveOutputChecks
    annotateOutputs
    ;
}
