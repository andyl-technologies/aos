##! lib/derivations/mk-derivation.nix — Core mkDerivation builder and derivation output helpers.
{
  defaultSystem,
  builderPath,
  throwIfNot,
  isDerivation,
  escapeShellArg,
  satisfies,
  canRun,
  mkPlatform,
  platformIsCompatible,
  constraintsCompatible,
  hardening,
  artifactLib,
  packagePlatform,
  unique,
  makePath,
  makeLibPath,
  makeIncPath,
  makeRpathFlags,
  phaseLib,
}: let
  inherit
    (phaseLib)
    defaultPhases
    fixupPhase
    crossElfFixupPhase
    darwinCrossFixupPhase
    scrubPhase
    targetPlatformMetadataPhase
    addPhaseAfter
    phasesToScript
    ;
  # ---------------------------------------------------------------------------
  # Derivation path helpers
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
  # Internal: collect transitive propagated deps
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
  # Internal: extract constraints from any dep shape
  # ---------------------------------------------------------------------------
  # Handles mkDerivation results (.constraints), tier packages (.meta), and
  # bare derivations (no data → null, skip validation).
  getDepConstraints = dep:
    if dep ? constraints
    then {
      execute = dep.constraints.execute;
      target = dep.constraints.target;
    }
    else if dep ? meta
    then {
      execute = dep.meta.execute or null;
      target = dep.meta.target or null;
    }
    else {
      execute = null;
      target = null;
    };

  # ---------------------------------------------------------------------------
  # mkDerivation
  # ---------------------------------------------------------------------------
  # mkDerivation {
  #   pname;           — package name
  #   version;         — package version
  #   src;             — source (path, fetchurl result, etc.)
  #   buildDeps;       — build-time dependencies (nativeBuildInputs equivalent)
  #   runtimeDeps;     — runtime dependencies (buildInputs equivalent)
  #   propagatedDeps;  — propagated dependencies (propagatedBuildInputs equivalent)
  #   dependencySearchDeps;      — dependencies searched by the host compiler
  #   buildDependencySearchDeps; — dependencies searched by build compilers
  #   phases;          — ordered list of { name; script; } records
  #   meta;            — package metadata
  #   update;          — primitive maintenance metadata (evaluation only)
  #   storeDir;        — store directory (default: /nix/store)
  #   hostPlatform;    — structured platform where the output executes
  #   targetPlatform;  — structured code-generation target
  #   hostSystem;      — system where the output executes
  #   buildExecutionSystem; — system where build dependencies execute
  #   ...              — additional attributes passed to builtins.derivation
  # }
  mkDerivation = args @ {
    pname ? null,
    version ? "0",
    src ? null,
    buildDeps ? [],
    runtimeDeps ? [],
    propagatedDeps ? [],
    dependencySearchDeps ? null,
    buildDependencySearchDeps ? null,
    phases ? defaultPhases,
    passBuildScriptAsFile ? false,
    meta ? {},
    storeDir ? "/nix/store",
    system ? defaultSystem,
    hostPlatform ? null,
    targetPlatform ? null,
    hostSystem ? null,
    buildExecutionSystem ? null,
    shell ? builderPath,
    outputs ? ["out"],
    configureFlags ? "",
    makeFlags ? "",
    installFlags ? "",
    cmakeFlags ? "",
    mesonFlags ? "",
    patches ? [],
    postPatch ? "",
    preConfigure ? "",
    postConfigure ? "",
    preBuild ? "",
    postBuild ? "",
    preInstall ? "",
    postInstall ? "",
    passthru ? {},
    update ? null,
    checks ? null,
    # ── Compiler-hardening policy ─────────────────────────────────────
    # Per-package opt-in / opt-out over the central token set. The
    # effective set is (defaultHardeningFlags ++ hardeningEnable) minus
    # hardeningDisable, with implication and platform-filtering rules from
    # lib/hardening.nix, exported to the builder as AOS_HARDENING_ENABLE
    # and consumed by the cc-wrapper. `hardeningDisable = [ "all" ]` clears
    # every token; unknown tokens are evaluation errors. defaultHardeningFlags
    # is supplied by the stdenv and is normally not set per package.
    hardeningEnable ? [],
    hardeningDisable ? [],
    defaultHardeningFlags ? [],
    # ── Reference-control attrs (Nix-enforced at build time) ──────────
    # Pass-through to `builtins.derivation`. If set, Nix fails the build
    # if the output's closure (or direct references) breaks the rule.
    # Use to lock in Phase 2 closure-bloat wins: once a package builds
    # clean, setting `allowedRequisites = [...]` to the expected list
    # catches any future regression at build time rather than at initrd-
    # size review.
    #
    #   allowedRequisites    — whitelist (null = unconstrained). Every
    #                          path in the closure must appear here.
    #   allowedReferences    — whitelist for *direct* references only.
    #   disallowedRequisites — blacklist for closure (any path in this
    #                          list appearing anywhere in the closure
    #                          fails the build).
    #   disallowedReferences — blacklist for direct references only.
    #
    # Typical rollout: flip on a canary package (e.g. pkgs.bash) with a
    # minimal allowedRequisites of glibc/gcc/linux-headers/etc.; once it
    # builds, promote the attr through the package set. Only set on the
    # derivations you've actually audited — leaving these null means
    # "no change from historical behavior."
    allowedRequisites ? null,
    allowedReferences ? null,
    disallowedRequisites ? [],
    disallowedReferences ? [],
    # Per-output reference checks. When set, the derivation runs with
    # __structuredAttrs = true so Nix honors outputChecks.<out>.disallowed*
    # / allowed* on a per-output basis. Example:
    #   outputChecks = { out = { disallowedReferences = [ gcc ]; }; };
    # When null (default), behaves identically to historical mkDerivation.
    outputChecks ? null,
    platformSupport ? null,
    ...
  }: let
    normalizedPlatformSupport =
      if platformSupport == null
      then null
      else packagePlatform.normalize "package '${effectivePname}' platformSupport" platformSupport;
    useStructuredAttrs = outputChecks != null;
    mergeAllowed = inherited: perOutput:
      if inherited == null
      then perOutput
      else if perOutput == null
      then inherited
      else builtins.filter (value: builtins.elem value perOutput) inherited;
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
    effectiveOutputChecks =
      if !useStructuredAttrs
      then null
      else
        builtins.listToAttrs (
          builtins.map (output: {
            name = output;
            value = mergeOutputCheck output;
          }) (unique (outputs ++ builtins.attrNames outputChecks))
        );
    # Accept either `name` (direct) or `pname` (computed as pname-version).
    name =
      args.name
      or (
        if pname != null
        then "${pname}-${version}"
        else throw "mkDerivation: either 'pname' or 'name' must be provided"
      );
    effectivePname =
      if pname != null
      then pname
      else name;

    # Collect all dependencies for PATH, including transitive propagated deps.
    # e.g. if dbus depends on libselinux and libselinux propagates pcre2,
    # then pcre2 will be on dbus's PKG_CONFIG_PATH automatically.
    directDeps = buildDeps ++ runtimeDeps ++ propagatedDeps;
    allBuildDeps = collectPropagated directDeps directDeps;
    nativeBuildClosure = collectPropagated buildDeps buildDeps;
    dependencySearchClosure =
      if dependencySearchDeps == null
      then allBuildDeps
      else collectPropagated dependencySearchDeps dependencySearchDeps;
    buildDependencySearchClosure =
      if buildDependencySearchDeps == null
      then nativeBuildClosure
      else collectPropagated buildDependencySearchDeps buildDependencySearchDeps;

    # Prepend patch phase if patches are provided
    patchPhase = {
      name = "patch";
      script = ''
        # Apply patches
        ${builtins.concatStringsSep "\n" (builtins.map (p: "patch -p1 < ${p}") patches)}
        ${postPatch}
      '';
    };

    effectivePhases =
      if patches != [] || postPatch != ""
      then addPhaseAfter phases "unpack" patchPhase
      else phases;

    # Inject pre/post hooks into phases
    finalPhases =
      builtins.map (
        phase:
          if phase.name == "configure" && (preConfigure != "" || postConfigure != "")
          then phase // {script = preConfigure + "\n" + phase.script + "\n" + postConfigure;}
          else if phase.name == "build" && (preBuild != "" || postBuild != "")
          then phase // {script = preBuild + "\n" + phase.script + "\n" + postBuild;}
          else if phase.name == "install" && (preInstall != "" || postInstall != "")
          then phase // {script = preInstall + "\n" + phase.script + "\n" + postInstall;}
          else phase
      )
      effectivePhases;

    # Append the fixup phase (strip + shrink-rpath) defined above. The
    # fixup must run after install for every derivation; without it,
    # debug sections embed gcc store paths that drag the ~230 MB compiler
    # into every package's closure. Skip if the caller already supplied
    # a fixup — the cargo/go/bazel phase templates bundle their own.
    #
    # scrubPhase always runs last, regardless of whether the caller
    # supplied a custom fixup. Inlining it into fixup would skip it
    # whenever cargo/go/bazel templates override the fixup phase.
    defaultFixupPhase =
      if
        buildPlatform.system
        != outputPlatform.system
        && outputPlatform.objectFormat == "macho"
      then darwinCrossFixupPhase
      else if buildPlatform.system != outputPlatform.system
      then crossElfFixupPhase
      else fixupPhase;

    # A published output must itself retain dependencies needed by consumers;
    # builder inputs alone do not become references in the output closure.
    propagatedDependencyMetadataPhase = {
      name = "propagated-dependency-metadata";
      script = ''
        for outputName in ''${AOS_OUTPUT_NAMES:-out}; do
          eval "outputPath=\"\''${$outputName:-}\""
          [ -d "$outputPath" ] && [ ! -L "$outputPath" ] || continue
          mkdir -p "$outputPath/nix-support"
          printf '%s\n' ${builtins.concatStringsSep " " (map (dependency: escapeShellArg (builtins.toString dependency)) propagatedDeps)} \
            > "$outputPath/nix-support/propagated-build-inputs"
        done
      '';
    };

    allPhases =
      (
        if builtins.any (p: p.name == "fixup") finalPhases
        then finalPhases
        else finalPhases ++ [defaultFixupPhase]
      )
      ++ [scrubPhase]
      ++ (
        if propagatedDeps == []
        then []
        else [propagatedDependencyMetadataPhase]
      )
      ++ [(targetPlatformMetadataPhase outputPlatform.system)];

    builder = phasesToScript allPhases shell useStructuredAttrs;

    # Linux limits each exec argument to 128 KiB. Keep the choice explicit:
    # measuring every script here can force target dependencies too early.
    largeBuilder = passBuildScriptAsFile;

    # Extra args to pass through to builtins.derivation
    extraArgs = builtins.removeAttrs args [
      "name"
      "pname"
      "version"
      "src"
      "buildDeps"
      "runtimeDeps"
      "propagatedDeps"
      "dependencySearchDeps"
      "buildDependencySearchDeps"
      "phases"
      "passBuildScriptAsFile"
      "meta"
      "storeDir"
      "system"
      "hostPlatform"
      "targetPlatform"
      "hostSystem"
      "buildExecutionSystem"
      "shell"
      "outputs"
      "configureFlags"
      "makeFlags"
      "installFlags"
      "cmakeFlags"
      "mesonFlags"
      "patches"
      "postPatch"
      "preConfigure"
      "postConfigure"
      "preBuild"
      "postBuild"
      "preInstall"
      "postInstall"
      "passthru"
      "update"
      "checks"
      "platformSupport"
      "hardeningEnable"
      "hardeningDisable"
      "defaultHardeningFlags"
      "allowedRequisites"
      "allowedReferences"
      "disallowedRequisites"
      "disallowedReferences"
      "outputChecks"
    ];

    # ── Chaining constraint validation ────────────────────────────────
    schedulingPlatform = mkPlatform system;
    buildPlatform = mkPlatform (
      if buildExecutionSystem != null
      then buildExecutionSystem
      else system
    );
    selectedOutputPlatform =
      if hostPlatform != null
      then hostPlatform
      else if hostSystem != null
      then mkPlatform hostSystem
      else buildPlatform;
    # Toolchain bootstrap records may override `.system` to the physical Nix
    # scheduler while retaining the real output identity in constraints. The
    # derivation-facing record always restores the canonical output system.
    outputPlatform =
      selectedOutputPlatform
      // {
        system = "${selectedOutputPlatform.constraints.cpu}-${selectedOutputPlatform.constraints.os}";
      };
    selectedCodeTargetPlatform =
      if targetPlatform != null
      then targetPlatform
      else if meta ? target && meta.target ? cpu && meta.target ? os
      then mkPlatform "${meta.target.cpu}-${meta.target.os}"
      else outputPlatform;
    codeTargetPlatform =
      selectedCodeTargetPlatform
      // {
        system = "${selectedCodeTargetPlatform.constraints.cpu}-${selectedCodeTargetPlatform.constraints.os}";
      };
    derivationPlatforms = {
      build = buildPlatform;
      host = outputPlatform;
      target = codeTargetPlatform;
    };

    # Effective compiler-hardening token set, exported to the builder for
    # the cc-wrapper to translate into flags. Tokens are filtered for the
    # platform where the output runs, which differs from the build platform
    # during cross-compilation.
    hardeningEnableStr = hardening.effectiveString {
      inherit name hardeningEnable hardeningDisable;
      defaultFlags = defaultHardeningFlags;
      platform = outputPlatform;
    };

    # Concrete execution identity for this derivation. `meta.execute` remains
    # an eligibility constraint; it must not erase the CPU or ABI of the
    # particular output being produced.
    ourExecute = outputPlatform.constraints;

    # Rule 1: every buildDep must execute in the logical build environment or
    # on the physical scheduler. Cross transitions use both: target-native
    # tools run through binfmt while bootstrap helpers remain scheduler-native.
    validateDepExecute = dep: let
      dc = getDepConstraints dep;
      depName = dep.name or dep.pname or "(unknown)";
    in
      dc.execute
      == null
      || throwIfNot (canRun buildPlatform dc.execute || canRun schedulingPlatform dc.execute)
      "mkDerivation (${name}): build dep '${depName}' cannot execute on ${buildPlatform.system} or scheduler ${system}"
      true;

    # Rule 2: an explicitly identified compiler/code-generator must target
    # either build-machine programs or the requested code-generation platform.
    # Canadian-cross builds legitimately carry both roles in buildDeps.
    validateDepTarget = dep: let
      dc = getDepConstraints dep;
      depName = dep.name or dep.pname or "(unknown)";
    in
      dc.target
      == null
      || throwIfNot (
        constraintsCompatible dc.target codeTargetPlatform.constraints
        || constraintsCompatible dc.target buildPlatform.constraints
        || constraintsCompatible dc.target schedulingPlatform.constraints
      )
      "mkDerivation (${name}): toolchain '${depName}' targets incompatible platform"
      true;

    chainingOk =
      builtins.all validateDepExecute nativeBuildClosure
      && builtins.all validateDepTarget allBuildDeps;

    # Platform compatibility check: supports new-style structured constraints
    # (meta.build / meta.execute) and old-style meta.platforms string lists.
    platformOk =
      # New-style BUILD and EXECUTE constraints are independent and both apply
      # when a package declares both. The old string list remains an additional
      # compatibility boundary during migration.
      (!(meta ? build) || canRun buildPlatform meta.build || canRun schedulingPlatform meta.build)
      && (!(meta ? execute) || satisfies outputPlatform meta.execute)
      && (
        !(meta ? platforms)
        || platformIsCompatible
        "${outputPlatform.constraints.cpu}-${outputPlatform.constraints.os}"
        meta.platforms
      );

    drv = throwIfNot platformOk "${name} is not supported on ${outputPlatform.constraints.cpu}-${outputPlatform.constraints.os}" (
      throwIfNot chainingOk "${name}: dependency constraint validation failed" (
        builtins.derivation (
          {
            inherit name system;
            builder = shell;
            args =
              if largeBuilder
              then ["-c" ''exec "${shell}" "$__aosBuildScriptPath"'']
              else ["-c" builder];
            inherit outputs;

            # Source
            src =
              if src != null
              then src
              else "";

            # Environment variables for the build
            # Only native build dependencies contribute executables. Each tool
            # resolves its own runtime libraries through its recorded loader and
            # RPATH; a global loader path would mix incompatible library tiers.
            PATH = makePath nativeBuildClosure;

            # Configuration flags
            inherit
              configureFlags
              makeFlags
              installFlags
              cmakeFlags
              mesonFlags
              ;

            # The primary search paths belong to the compiler producing host
            # outputs. Cross stdenvs provide separate build-machine paths for
            # native generators compiled through CC_FOR_BUILD.
            C_INCLUDE_PATH = makeIncPath dependencySearchClosure;
            CPLUS_INCLUDE_PATH = makeIncPath dependencySearchClosure;
            LIBRARY_PATH = makeLibPath dependencySearchClosure;

            # Inject -Wl,-rpath for runtime dep lib dirs so binaries can find
            # shared libraries at runtime without LD_LIBRARY_PATH.
            # Includes transitive propagated deps but NOT buildDeps to avoid
            # dragging the compiler toolchain into the runtime closure.
            NIX_LDFLAGS = makeRpathFlags (
              collectPropagated (runtimeDeps ++ propagatedDeps) (runtimeDeps ++ propagatedDeps)
            );
            PKG_CONFIG_PATH = builtins.concatStringsSep ":" (
              builtins.map (d: "${builtins.toString d}/lib/pkgconfig") dependencySearchClosure
            );

            # Store the dependencies for runtime reference
            buildInputs = builtins.map builtins.toString runtimeDeps;
            nativeBuildInputs = builtins.map builtins.toString buildDeps;
            propagatedBuildInputs = builtins.map builtins.toString propagatedDeps;

            # Prefer store dir parameter
            NIX_STORE_DIR = storeDir;

            # Effective hardening tokens for the cc-wrapper. Always set (even
            # to "") so a build that opts out via hardeningDisable = [ "all" ]
            # is distinguishable from a non-build environment, where the
            # wrapper falls back to its baked-in default policy.
            AOS_HARDENING_ENABLE = hardeningEnableStr;
          }
          # Native derivations keep their historical environment. Cross
          # stdenvs opt into the additional build-machine search variables.
          // (
            if buildDependencySearchDeps != null
            then {
              AOS_BUILD_C_INCLUDE_PATH = makeIncPath buildDependencySearchClosure;
              AOS_BUILD_CPLUS_INCLUDE_PATH = makeIncPath buildDependencySearchClosure;
              AOS_BUILD_LIBRARY_PATH = makeLibPath buildDependencySearchClosure;
              PKG_CONFIG_PATH_FOR_BUILD = builtins.concatStringsSep ":" (
                builtins.map (d: "${builtins.toString d}/lib/pkgconfig") buildDependencySearchClosure
              );
            }
            else {}
          )
          # Reference-control blacklists. Empty list = no constraint, so
          # unconditional inclusion is safe. Under __structuredAttrs the
          # top-level disallowed* attrs are inert and trigger a Nix
          # warning; per-output equivalents live in `outputChecks`.
          // (
            if !useStructuredAttrs
            then {inherit disallowedRequisites disallowedReferences;}
            else {}
          )
          # Reference-control whitelists. `null` = unconstrained; we only
          # forward them to builtins.derivation when actually set, so the
          # default path is a no-op (preserves historical behavior for any
          # unaudited derivation).
          // (
            if allowedRequisites != null && !useStructuredAttrs
            then {inherit allowedRequisites;}
            else {}
          )
          // (
            if allowedReferences != null && !useStructuredAttrs
            then {inherit allowedReferences;}
            else {}
          )
          # Per-output reference checks require __structuredAttrs = true.
          // (
            if useStructuredAttrs
            then {
              __structuredAttrs = true;
              outputChecks = effectiveOutputChecks;
            }
            else {}
          )
          // extraArgs
          // (
            if largeBuilder
            then {
              __aosBuildScript = builder;
              passAsFile = (args.passAsFile or []) ++ ["__aosBuildScript"];
            }
            else {}
          )
        )
      )
    );

    # Named outputs are fresh derivation attrsets. Preserve the package-level
    # dependency and execution contract when consumers select one directly.
    outputMetadata =
      {
        inherit meta;
        inherit version runtimeDeps propagatedDeps;
        pname = effectivePname;
        platforms = derivationPlatforms;
        constraints = {
          build = buildPlatform.constraints;
          execute = ourExecute;
          target =
            if meta ? target
            then codeTargetPlatform.constraints
            else null;
        };
      }
      // (
        if normalizedPlatformSupport == null
        then {}
        else {platformSupport = normalizedPlatformSupport;}
      );
    annotatedOutputs = builtins.listToAttrs (
      builtins.map (output: {
        name = output;
        value = drv.${output} // outputMetadata;
      })
      outputs
    );

    # Attach metadata and override mechanism
    result =
      drv
      // annotatedOutputs
      // outputMetadata
      // {
        # Override mechanism
        override = overrideArgs:
          if builtins.isFunction overrideArgs
          then mkDerivation (overrideArgs args)
          else mkDerivation (args // overrideArgs);

        # overrideAttrs for modifying the derivation attributes
        overrideAttrs = f:
          mkDerivation (
            args
            // (
              if builtins.isFunction f
              then f args
              else f
            )
          );

        # passthru attributes (available without building the derivation)
        passthru =
          passthru
          // {
            inherit phases;
            platforms = derivationPlatforms;
          }
          // (
            if update != null
            then {
              aos = (passthru.aos or {}) // {maintenance = update;};
            }
            else {}
          );
      }
      // (
        if checks != null
        then {inherit checks;}
        else {}
      );
  in
    result;
in {
  inherit
    mkDerivation
    getOutput
    getBin
    getDev
    getExe
    getExe'
    ;
}
