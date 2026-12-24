##! Selected package-set platform and publication policy.
##!
##! Package recipes own support facts. This evaluator applies those facts to
##! the platform identities selected by the caller and never enumerates package
##! names, operating systems, CPUs, or publication targets itself.
{
  lib,
  packages,
  releasePlatforms,
  deferredPlatforms ? import ../qualification/deferred-platforms.nix,
}: let
  normalizedDeferredPlatforms =
    if
      builtins.all (system: (lib.mkPlatform system).isLinux) deferredPlatforms
      && lib.unique deferredPlatforms == deferredPlatforms
    then deferredPlatforms
    else throw "package platform policy: deferred platforms must be distinct Linux systems";
  normalizedReleasePlatforms =
    builtins.map (
      selected:
        if builtins.isString selected
        then lib.mkPlatform selected
        else selected
    )
    releasePlatforms;
  releaseSystems = builtins.map (selected: selected.system) normalizedReleasePlatforms;
  selectedPlatform = system:
    lib.findFirst (
      selected: selected.system == system
    ) (lib.mkPlatform system)
    normalizedReleasePlatforms;
  packageValue = name:
    packages.${name}
    or (throw "package platform policy: unknown package '${name}'");
  packageSupport = name: let
    package = packageValue name;
  in
    if !builtins.isAttrs package || !(package ? platformSupport)
    then throw "package platform policy: package '${name}' has no native platformSupport declaration"
    else lib.packagePlatform.normalize "package '${name}' platformSupport" package.platformSupport;
  supportsAxis = system: axis: name:
    lib.packagePlatform.supports (selectedPlatform system) (packageSupport name).${axis};
in rec {
  schema = "aos.package-platform-support/v1";
  platforms = releaseSystems;
  deferredPlatforms = normalizedDeferredPlatforms;

  # Structural eligibility remains independent of release deferral so the
  # qualification contract keeps its complete package classification.
  releaseDecisionWithSupport = system: support: let
    decision = publicationDecisionWithSupport system support;
  in
    if decision.state == "eligible" && builtins.elem system deferredPlatforms
    then {
      state = "blocked";
      rule = "platform-release-deferred/v1";
      reason = "Release publication is deferred on this platform";
    }
    else decision;

  releaseDecision = system: name:
    releaseDecisionWithSupport system (packageSupport name);

  releaseDerivationNames = system: names:
    if builtins.elem system deferredPlatforms
    then []
    else publicationEligibleNames system names;

  supportsTarget = system: name:
    supportsAxis system "host" name;

  targetPackageNames = system: names:
    builtins.filter (supportsTarget system) names;

  publicationDecisionWithSupport = system: support: let
    targetSupported = lib.packagePlatform.supports (selectedPlatform system) support.host;
    publicRole = support.role == "public-package";
  in
    if targetSupported && publicRole
    then {
      state = "eligible";
    }
    else {
      state = "not-applicable";
      rule =
        if !publicRole
        then "package-role/v1"
        else "package-host-constraint/v1";
      reason =
        if !publicRole
        then "Package is not declared as a public package"
        else "Package host constraints do not match the selected release target";
    };

  publicationDecision = system: name:
    publicationDecisionWithSupport system (packageSupport name);

  publicationEligibleNames = system: names:
    builtins.filter (
      name: (publicationDecision system name).state == "eligible"
    )
    names;

  publicationEligibleNamesAny = names:
    builtins.filter (
      name: let
        support = packageSupport name;
      in
        builtins.any (
          system: (publicationDecisionWithSupport system support).state == "eligible"
        )
        releaseSystems
    )
    names;

  releaseInventory = names: {
    schema_version = "aos.release.package-inventory/v1";
    platforms = releaseSystems;
    packages =
      map (name: let
        support = packageSupport name;
      in {
        inherit name;
        platforms =
          map (platform: {
            inherit platform;
            decision = releaseDecisionWithSupport platform support;
          })
          releaseSystems;
      })
      names;
  };

  releaseDerivations = {
    system,
    packages,
    names,
  }: let
    eligibleNames = releaseDerivationNames system names;
    outputStorePath = package: output:
      if output == "out"
      then package
      else package.${output};
  in {
    schema_version = "aos.release.derivation-inventory/v1";
    platform = system;
    packages =
      map (
        name: let
          package = packages.${name};
          selectedOutput = package.outputName or "out";
          publishedOutputs =
            if selectedOutput == "out"
            then package.outputs or ["out"]
            else [selectedOutput];
          normalizeSource = source: let
            sourcePath = toString source;
            storePath = builtins.match "^(/nix/store/[0-9a-z]{32}-[^/]+)(/.*)?$" sourcePath;
          in
            if storePath != null
            then builtins.head storePath
            # Checked-in subdirectories are not store roots during local
            # evaluation. Capture each as an immutable root so the release plan
            # can retain the same source evidence as container publication.
            else if builtins.isPath source
            then
              builtins.path {
                path = source;
                name = builtins.baseNameOf sourcePath;
              }
            else source;
          # Generated packages and language builders declare every source bundle
          # through this passthru contract. Ordinary packages retain their src.
          declaredSources =
            if package ? passthru && package.passthru ? evidenceSources
            then package.passthru.evidenceSources
            else if !(package ? src) || package.src == null
            then []
            else if builtins.isList package.src
            then package.src
            else if toString package.src == ""
            then []
            else [package.src];
          sourcePaths =
            map (
              source:
                builtins.unsafeDiscardStringContext (toString (normalizeSource source))
            )
            (declaredSources
              ++ (
                if package ? module && package.module != null
                then [package.module]
                else []
              ));
        in {
          inherit name;
          deployment =
            if !(package ? deploymentArtifact)
            then null
            else {
              derivation = builtins.unsafeDiscardStringContext package.deploymentArtifact.drvPath;
              output = package.deploymentArtifact.outputName or "out";
              store_path = builtins.unsafeDiscardStringContext (toString package.deploymentArtifact);
            };
          module_documentation =
            if !(package ? documentationArtifact)
            then null
            else {
              derivation = builtins.unsafeDiscardStringContext package.documentationArtifact.drvPath;
              output = package.documentationArtifact.outputName or "out";
              store_path = builtins.unsafeDiscardStringContext (toString package.documentationArtifact);
            };
          qualification =
            if !(package ? qualificationArtifact)
            then null
            else {
              derivation = builtins.unsafeDiscardStringContext package.qualificationArtifact.drvPath;
              output = package.qualificationArtifact.outputName or "out";
              store_path = builtins.unsafeDiscardStringContext (toString package.qualificationArtifact);
            };
          source_store_paths = builtins.attrNames (builtins.listToAttrs (
            map (source: {
              name = source;
              value = true;
            })
            sourcePaths
          ));
          publication = let
            license = package.meta.license or null;
            licenseExpression =
              if builtins.isList license
              then builtins.concatStringsSep " AND " license
              else license;
            version = package.version or null;
            description = package.meta.description or null;
            maintainers = package.meta.maintainers or [];
          in
            if version == null || description == null || licenseExpression == null || maintainers == []
            then null
            else {
              inherit version description maintainers;
              homepage = package.meta.homepage or null;
              license_expression = licenseExpression;
              output_packages = builtins.mapAttrs (_: definition: definition.output) (package.outputPackages or {});
            };
          derivation = builtins.unsafeDiscardStringContext package.drvPath;
          outputs =
            map (
              output: {
                # A public alias of one non-default derivation output is itself a
                # single-output package root. Normalize that selected root to `out`
                # so package qualification cannot silently exercise a sibling output.
                name =
                  if selectedOutput == "out"
                  then output
                  else "out";
                # A named attribute can select a separately built derivation.
                # Record its exact output identity rather than the logical alias.
                derivation = builtins.unsafeDiscardStringContext (package.${output}.drvPath or package.drvPath);
                output = package.${output}.outputName or output;
                deployment = let
                  selected = package.${output} or package;
                in
                  if !(selected ? deploymentArtifact)
                  then null
                  else {
                    derivation = builtins.unsafeDiscardStringContext selected.deploymentArtifact.drvPath;
                    output = selected.deploymentArtifact.outputName or "out";
                    store_path = builtins.unsafeDiscardStringContext (toString selected.deploymentArtifact);
                  };
                store_path = builtins.unsafeDiscardStringContext (toString (
                  outputStorePath package output
                ));
              }
            )
            publishedOutputs;
        }
      )
      eligibleNames;
  };

  # JSON evaluation discards string context from the release inventory. Expose
  # every derivation that can appear in the plan so the release builder can
  # register those exact roots before realizing their recorded output paths.
  releaseDerivationRoots = {
    system,
    packages,
    names,
  }: let
    selectedPackages = map (
      name: packages.${name}
    ) (releaseDerivationNames system names);
    publicationArtifacts = builtins.concatMap (package: let
      selectedOutput = package.outputName or "out";
      outputs =
        if selectedOutput == "out"
        then package.outputs or ["out"]
        else [selectedOutput];
      # Each published output has its own envelope binding and provenance.
      # Root those exact companions before the release builder realizes them.
      deployments = builtins.concatMap (output: let
        selected = package.${output} or package;
      in
        lib.optional (selected ? deploymentArtifact) selected.deploymentArtifact)
      outputs;
      deploymentDerivations = map (artifact: builtins.unsafeDiscardStringContext artifact.drvPath) deployments;
    in
      deployments
      ++ lib.optional (package
        ? deploymentArtifact
        && !(builtins.elem (builtins.unsafeDiscardStringContext package.deploymentArtifact.drvPath) deploymentDerivations))
      package.deploymentArtifact
      ++ lib.optional (package ? documentationArtifact) package.documentationArtifact
      ++ lib.optional (package ? qualificationArtifact) package.qualificationArtifact)
    selectedPackages;
  in
    selectedPackages
    ++ builtins.concatMap (package: let
      selectedOutput = package.outputName or "out";
      outputs =
        if selectedOutput == "out"
        then package.outputs or ["out"]
        else [selectedOutput];
    in
      map (output: package.${output}) (builtins.filter (output:
        (package.${output}.drvPath or package.drvPath) != package.drvPath)
      outputs))
    selectedPackages
    ++ publicationArtifacts;

  publicationMatrix = names:
    builtins.listToAttrs (
      map (system: {
        name = system;
        value = targetPackageNames system names;
      })
      releaseSystems
    );

  selectTargetPackages = system: selectedPackages: names:
    builtins.listToAttrs (
      map (name: {
        inherit name;
        value = selectedPackages.${name};
      }) (targetPackageNames system names)
    );

  annotate = name: package:
    if !(package ? platformSupport)
    then throw "package platform policy: selected package '${name}' lost its native platformSupport projection"
    else if packageSupport name != package.platformSupport
    then throw "package platform policy: selected package '${name}' changed its native platformSupport projection across package-set splices"
    else package;

  validate = names: let
    missing =
      builtins.filter (
        name: let
          package = packageValue name;
        in
          !builtins.isAttrs package || !(package ? platformSupport)
      )
      names;
    invalid = builtins.filter (
      name:
        !(
          builtins.tryEval (
            builtins.deepSeq (packageSupport name) true
          )
        )
        .success
    ) (builtins.filter (name: !(builtins.elem name missing)) names);
  in
    if missing != []
    then throw "package platform policy: packages without native declarations: ${builtins.toJSON missing}"
    else if invalid != []
    then throw "package platform policy: invalid native declarations: ${builtins.toJSON invalid}"
    else true;
}
