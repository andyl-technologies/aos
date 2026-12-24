##! pkgs/build-support/_companions.nix — Package deployment, documentation, and qualification companions.
{
  lib,
  stdenv,
  resolvedBuildPackages,
  callPackage,
  packageVersions,
  artifactLib,
}: let
  # Companion metadata is an artifact of a package, not another installable
  # package. Using the public builder here would recursively attach companions.
  # Keep these builders limited to text tools so inert catalog locators cannot
  # become scanned compiler references.
  artifactBuilders.writeTextFile = lib.build.writeArtifact {
    inherit (resolvedBuildPackages) bash coreutils;
    system = stdenv.buildPlatform.system;
  };

  # Package recipes declare their smoke test as `smokeTest`.
  authoredSmokeTest = packageName: attrs:
    if attrs ? qualification
    then throw "Package '${packageName}' sets qualification; declare its smoke test as smokeTest."
    else attrs.smokeTest or null;

  moduleDependencies = lib.packageModuleDependencies;

  # The companion document keeps its `aos.package.qualification` schema and
  # `qualificationDocument`/`qualificationArtifact` names, which published
  # packages already carry.
  qualificationArtifactsFor = package:
    lib.optionalAttrs (package ? smokeTest) (let
      packageName = package.catalogName or package.pname or package.name;
      projected = lib.qualification.projectPackageProbe {
        owner = packageName;
        probe = package.smokeTest;
      };
      selfOnlySelectors = builtins.all (selector: selector.package == packageName) projected.selectors;
      selectedPackageNames = lib.unique (map (selector: selector.package) projected.selectors);
      dependencies =
        if selfOnlySelectors
        then [
          {
            key = builtins.toString package;
            value = package;
          }
        ]
        else
          builtins.genericClosure {
            startSet = [
              {
                key = builtins.toString package;
                value = package;
              }
            ];
            operator = item:
              map (dependency: {
                key = builtins.toString dependency;
                value = dependency;
              }) ((item.value.runtimeDeps or [])
                ++ (item.value.buildDeps or [])
                ++ (item.value.propagatedDeps or [])
                ++ (map moduleDependencies.seed (item.value.moduleDeps or [])));
          };
      retainOutput = item: knownOutputs: output: let
        itemPackageName = item.value.catalogName or item.value.pname or item.value.name;
      in
        if !(builtins.elem itemPackageName selectedPackageNames)
        then knownOutputs
        else let
          selector = {
            package = itemPackageName;
            inherit output;
          };
          key = builtins.toJSON selector;
          path = builtins.toString (item.value.${output} or item.value);
        in
          if !(builtins.elem selector projected.selectors)
          then knownOutputs
          # A package qualifies its own outputs, even when building or testing
          # it needs an earlier variant of that same package. Dependency
          # selectors still require a unique artifact in the declared closure.
          else if selector.package == packageName && item.key != builtins.toString package
          then knownOutputs
          else if knownOutputs ? ${key} && knownOutputs.${key} != path
          then throw "Package '${packageName}' smoke test selects conflicting artifacts for ${key}."
          else knownOutputs // {${key} = path;};
      outputs = builtins.foldl' (known: item:
        builtins.foldl' (retainOutput item) known (item.value.outputs or ["out"])) {}
      dependencies;
      artifacts =
        map (selector: let
          key = builtins.toJSON selector;
        in {
          inherit selector;
          path = outputs.${key} or (throw "Package '${packageName}' smoke test selector ${key} is outside its declared dependency closure.");
        })
        projected.selectors;
      document = {
        schema = "aos.package.qualification";
        package = {
          name = packageName;
          version = package.version or "0";
        };
        inherit (projected) selectors;
        inherit artifacts;
        probe = projected.value;
      };
      # Qualification companions retain direct store references to the package
      # payload they qualify. When that package is an aggregate release root
      # pairing restricted components with corresponding source, copy its
      # `nix-support/aos-release-policy` onto the companion root so strict
      # publication checks verify direct co-retention on every published root.
      releasePolicySource =
        if
          ((package.passthru or {}).standaloneRelease or false)
          && (package.passthru or {}) ? correspondingSource
        then package
        else null;
    in {
      qualificationDocument = document;
      qualificationArtifact = artifactBuilders.writeTextFile (
        {
          name = "${packageName}-qualification";
          destination = "/qualification.json";
          text = builtins.toJSON document;
        }
        // lib.optionalAttrs (releasePolicySource != null) {
          inherit releasePolicySource;
        }
      );
    });

  deploymentLib = import ../../lib {system = stdenv.hostPlatform.system;};
  compatibility = deploymentLib.releaseCompatibility;
  # Most packages declare neither a Nix module nor moduleDeps. Evaluate the
  # base empty-module documentation fixed point once per platform so each
  # module-free package reuses its invariant options and abilities tables
  # without running lib.evalModules hundreds of times per platform.
  emptyModuleDocumentation =
    (deploymentLib.evalPackageModules {
      scope = ["package" "_empty"];
      packages = [];
    })
    .documentation;

  nativeArtifactsFor = package: let
    # Stdenv-linked cross packages do not pass through pkgs/default.nix's
    # mkDerivation, so their raw Nix `system` is the build host. Default
    # `targetSystem` to this package set's host platform before building
    # deployment envelopes and module documentation.
    packageWithTarget =
      if package ? targetSystem
      then package
      else package // {targetSystem = stdenv.hostPlatform.system;};
    packageName = artifactLib.nameFor packageWithTarget;
    hasModuleMetadata =
      (packageWithTarget.module or null)
      != null
      || (packageWithTarget.moduleDeps or []) != []
      || (packageWithTarget.osVersion or null) != null;
    # Packages without moduleDeps trivially satisfy checkSeeds without walking
    # the module resolver and re-checking runtime dependency references.
    deployment = assert (packageWithTarget.moduleDeps or []) == [] || compatibility.checkSeeds [packageWithTarget];
      artifactLib.envelope packageWithTarget;
    documentation =
      if !hasModuleMetadata
      then {
        schema = "aos.module.documentation";
        scope = ["package" packageName];
        system = stdenv.hostPlatform.system;
        packages = [(artifactLib.releaseIdentity packageWithTarget)];
        inherit (emptyModuleDocumentation) options abilities;
        osRelease = null;
        osRequirements = [];
        moduleRequirements = [];
      }
      else
        (deploymentLib.evalPackageModules {
          scope = ["package" packageName];
          packages = [packageWithTarget];
        })
        .documentation;
    documentationSources =
      if !hasModuleMetadata
      then []
      else
        builtins.map (record: record.configRoot)
        (deploymentLib.packageModules.closure [packageWithTarget]);
    # Documentation can describe available payloads without selecting them.
    # Only its authenticated module source locations carry retention contexts.
    documentationText =
      if documentationSources == []
      then builtins.unsafeDiscardStringContext (builtins.toJSON documentation)
      else
        builtins.appendContext
        (builtins.unsafeDiscardStringContext (builtins.toJSON documentation))
        (builtins.getContext (builtins.toJSON documentationSources));
  in {
    inherit deployment documentation;
    deploymentArtifact = artifactBuilders.writeTextFile {
      name = "${packageName}-${packageWithTarget.outputName or "out"}-deployment";
      destination = "/deployment.json";
      text = builtins.toJSON deployment;
    };
    documentationArtifact = artifactBuilders.writeTextFile {
      name = "${packageName}-documentation";
      destination = "/options.json";
      text = documentationText;
    };
  };

  # Audited bootstrap payloads keep their derivations while receiving the same
  # source-independent publication companions as ordinary packages.
  withNativeArtifacts = package: let
    actualOutput = package.outputName or "out";
    primaryOutput =
      if builtins.elem actualOutput (package.outputs or ["out"])
      then actualOutput
      else "out";
    targetSystem = package.targetSystem or stdenv.hostPlatform.system;
    # Secondary outputs may point to separately built single-output derivations
    # (for example glibc's finalized `bin` utilities). Carry the owning
    # package's logical `outputs` list and `targetSystem` onto every output
    # view while preserving each view's physical `drvPath` and `outputName`.
    common =
      builtins.intersectAttrs {
        pname = null;
        catalogName = null;
        version = null;
        versionRequirement = null;
        outputs = null;
        meta = null;
        module = null;
        moduleDeps = null;
        runtimeDeps = null;
        system = null;
        targetSystem = null;
        platformSupport = null;
        smokeTest = null;
        qualificationDocument = null;
        qualificationArtifact = null;
      }
      package
      // {inherit targetSystem;};
    views = builtins.listToAttrs (builtins.map (output: {
      name = output;
      value =
        if output == primaryOutput
        then result
        else let
          selected = (package.${output} or package) // common // views // nativeArtifactsFor selected;
        in
          selected;
    }) (package.outputs or [primaryOutput]));
    result = package // {inherit targetSystem;} // views // {${actualOutput} = result;} // nativeArtifactsFor result;
  in
    if package ? deploymentArtifact
    then package
    else result;

  defaultMaintainers = ["Andyl, Inc."];

  withDistributionMeta = extra: drv:
    drv
    // {
      meta =
        (drv.meta or {})
        // {
          maintainers = drv.meta.maintainers or defaultMaintainers;
        }
        // extra;
    };

  withDefaultMaintainers = withDistributionMeta {};

  withPlatformSupport = declaration: package:
    withNativeArtifacts (package
      // {
        inherit (declaration) platformSupport;
      });

  # Qualification metadata is independent of the package deployment interface.
  withQualification = {
    packageName,
    version,
    packageProbe,
    platformSupport ? null,
  }: package: let
    release = packageVersions.normalize version;
    normalized = lib.qualification.normalizePackageProbe packageProbe;
    # Giving a selected derivation output its own public package coordinate
    # creates one logical payload, rather than borrowing its parent's siblings
    # or service module declarations.
    selectedAlias =
      (package.outputName or "out")
      != "out"
      && packageName != (package.catalogName or package.pname or package.name);
    payload =
      if selectedAlias
      then
        (builtins.removeAttrs package ((package.outputs or [])
          ++ [
            "module"
            "moduleDeps"
            "outputPackages"
          ]))
        // {
          pname = packageName;
          outputs = ["out"];
          out = package;
        }
      else package;
    authored =
      payload
      // {
        catalogName = packageName;
        inherit (release) version versionRequirement;
        smokeTest = normalized;
      };
    result =
      authored
      // qualificationArtifactsFor authored
      // lib.optionalAttrs (platformSupport != null) {
        platformSupport = lib.packagePlatform.normalize "package '${packageName}' platformSupport" platformSupport;
      };
  in
    # A qualified alias may start from a package that already has companions.
    # Regenerate them with this alias's release policy and identity.
    builtins.deepSeq normalized (withNativeArtifacts (builtins.removeAttrs result [
      "deployment"
      "documentation"
      "deploymentArtifact"
      "documentationArtifact"
    ]));

  # Bootstrap tools retain their audited derivations, but need the same public
  # metadata as their target builds. Never attach a different source version.
  withBootstrapPublication = name: let
    # Read only the declaration: realizing the target derivation here would
    # recurse through the very bootstrap tools whose metadata we are filling.
    package = callPackage (../base + "/${name}.nix") {
      mkDerivation = attrs: attrs;
    };
    release = packageVersions.normalize package.version;
    bootstrap = stdenv.${name};
    version = (builtins.parseDrvName bootstrap.name).version;
    annotated =
      (withDistributionMeta package.meta bootstrap)
      // {
        inherit version;
        inherit (release) versionRequirement;
        pname = name;
        catalogName = name;
      };
  in
    assert version == release.version;
      if authoredSmokeTest name package == null
      then annotated
      else
        withQualification {
          packageName = name;
          version = package.version;
          packageProbe = authoredSmokeTest name package;
        }
        annotated;
in {
  inherit
    artifactBuilders
    authoredSmokeTest
    qualificationArtifactsFor
    nativeArtifactsFor
    withNativeArtifacts
    defaultMaintainers
    withDistributionMeta
    withDefaultMaintainers
    withPlatformSupport
    withQualification
    withBootstrapPublication
    ;
}
