##! pkgs/build-support/_splicing.nix — Cross-compilation build-dependency splicing and argument proxies.
{
  lib,
  stdenv,
  resolvedBuildPackages,
  self,
  extraScope,
}: let
  # Existing package recipes historically referred to one package fixed point
  # for both tools and target libraries. Preserve their authored buildDeps API
  # while resolving cross-target executables through the native build package
  # set. Native dependencies retain the exact package the recipe selected,
  # including completed bootstrap tools and explicitly configured variants.
  # A version mismatch is left untouched so constraint validation fails visibly
  # instead of silently substituting another tool.
  buildDependencyAliases = {
    make = "gnumake";
    node = "nodejs";
    pkgconf = "pkg-config";
    python = "python3";
    jdk = "openjdk";
  };

  spliceBuildDependency = dep:
    if !stdenv.isCross || !builtins.isAttrs dep
    then dep
    else let
      pname = dep.pname or null;
      mainProgram = dep.meta.mainProgram or null;
      version = dep.version or null;
      versionParts =
        if version != null
        then builtins.match "([0-9]+)\\.([0-9]+).*" version
        else null;
      major =
        if versionParts != null
        then builtins.elemAt versionParts 0
        else null;
      minor =
        if versionParts != null
        then builtins.elemAt versionParts 1
        else null;
      aliasKey =
        if pname != null && builtins.hasAttr pname buildDependencyAliases
        then pname
        else if mainProgram != null && builtins.hasAttr mainProgram buildDependencyAliases
        then mainProgram
        else null;
      candidateNames = lib.unique (
        lib.optionals (pname != null && major != null && minor != null) [
          "${pname}-${major}_${minor}"
          "${pname}-${major}-${minor}"
        ]
        ++ lib.optionals (pname != null && major != null) ["${pname}-${major}"]
        ++ lib.optional (pname != null) pname
        ++ lib.optional (mainProgram != null) mainProgram
        ++ lib.optional (aliasKey != null) buildDependencyAliases.${aliasKey}
      );
      candidates = builtins.map (name: resolvedBuildPackages.${name}) (
        builtins.filter (name: builtins.hasAttr name resolvedBuildPackages) candidateNames
      );
      matchingCandidates =
        builtins.filter (
          candidate:
            version
            == null
            || !(candidate ? version)
            || version == candidate.version
        )
        candidates;
      selectedOutput = dep.outputName or null;
      selectedCandidate =
        if matchingCandidates != []
        then builtins.head matchingCandidates
        else null;
    in
      if selectedCandidate != null
      then
        if selectedOutput != null && builtins.hasAttr selectedOutput selectedCandidate
        then builtins.getAttr selectedOutput selectedCandidate
        else selectedCandidate
      else dep;

  # Lightweight package arguments break cycles introduced when foundational
  # tools are themselves target packages. Build-dependency splicing can read
  # the stable pname without forcing the target derivation; uses in runtime
  # dependencies or string interpolation still resolve the real target output.
  targetToolArgumentNames = [
    "bash"
    "coreutils"
    "gnumake"
    "sed"
    "grep"
    "findutils"
    "gawk"
    "diffutils"
    "tar"
    "gzip"
    "patch"
    "cmake"
  ];

  targetPackageArgumentProxy = name: {
    type = "derivation";
    inherit name;
    pname = name;
    outputs = ["out"];
    outputName = "out";
    outPath = self.${name}.outPath;
    drvPath = self.${name}.drvPath;
    # Recipes may read the target tool's source as a test fixture. The source
    # does not depend on the platform, and staying lazy keeps the proxy from
    # forcing the target package while arguments are resolved.
    src = self.${name}.src;
    deploymentArtifact = self.${name}.deploymentArtifact;
    meta = {};
    __toString = _: builtins.toString self.${name};
  };

  packageArgumentScope =
    self
    // extraScope
    // lib.optionalAttrs stdenv.isCross (
      builtins.listToAttrs (
        builtins.map (name: {
          inherit name;
          value = targetPackageArgumentProxy name;
        })
        targetToolArgumentNames
      )
    );
in {
  inherit
    spliceBuildDependency
    targetPackageArgumentProxy
    packageArgumentScope
    ;
}
