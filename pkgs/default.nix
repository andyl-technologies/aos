##! ANDYL OS — Package set composition.
##! Imports all package definitions and wires dependencies together.
##! The stdenv argument provides the production toolchain (GCC 16.2.0) and all
##! build infrastructure. All packages are built hermetically from source — no nixpkgs.
{
  lib,
  stdenv,
  buildPackages ? null,
  firmwarePackages ? null,
  targetPackages ? null,
  releasePlatforms ? [stdenv.hostPlatform],
  sharedImageCacheDir ? null,
  sharedGoCacheDir ? null,
  sharedBazelCacheDir ? null,
  sharedBazelRemoteSocket ? null,
  sharedBazelRemoteExec ? false,
  sharedRustTargetDir ? null,
  sharedRustIncremental ? false,
  sharedAccacheDir ? null,
  sharedAccacheStateDir ? null,
  sharedAccacheReapiSocket ? null,
  ordinaryToolchainPackages ? null,
}:
assert (sharedAccacheDir == null && sharedAccacheReapiSocket == null) == (sharedAccacheStateDir == null);
assert !sharedBazelRemoteExec || sharedBazelRemoteSocket != null; let
  anySharedCache =
    sharedGoCacheDir
    != null
    || sharedBazelCacheDir != null
    || sharedBazelRemoteSocket != null
    || sharedRustTargetDir != null
    || sharedRustIncremental
    || sharedAccacheDir != null
    || sharedAccacheReapiSocket != null;

  fetchurl = lib.fetchurl;
  fetchgit = lib.fetchgit;

  mkUpstream = import ./build-support/_upstream.nix {
    inherit lib fetchurl;
    platform = stdenv.hostPlatform.system;
  };
  mkGithubUpstream = import ./build-support/_github-upstream.nix {
    inherit mkUpstream;
  };
  mkManualUpstream = import ./build-support/_manual-upstream.nix {
    platform = stdenv.hostPlatform.system;
  };

  declarationPackages =
    if buildPackages != null
    then buildPackages
    else self;

  platformSupport = import ./_target-policy.nix {
    inherit lib releasePlatforms;
    # Package declarations are invariant across splices. Reading them from
    # the native package set avoids evaluating an unsupported cross package
    # merely to decide that its host constraint excludes it.
    packages = declarationPackages;
  };

  # Cross package-set roles. `self` is the host package set: its outputs run
  # on stdenv.hostPlatform. Build tools must be selected from buildPackages so
  # they execute on stdenv.buildPlatform, while targetPackages is available to
  # compiler packages whose code-generation target differs from their host.
  # Native evaluation collapses all three roles to the same fixed point.
  resolvedBuildPackages =
    if buildPackages != null
    then buildPackages
    else self;
  resolvedTargetPackages =
    if targetPackages != null
    then targetPackages
    else self;

  splicing = import ./build-support/_splicing.nix {
    inherit lib stdenv resolvedBuildPackages self;
    extraScope = {
      inherit firmwarePackages aosWorkspaceIntegrationSource aosWorkspaceSliceFor aosWorkspaceVendor;
    };
  };
  inherit (splicing) spliceBuildDependency packageArgumentScope;

  # Raw stdenv.mkDerivation, without nuke-references injected. Used by
  # nuke-references itself (to break the self-referential cycle).
  rawMkDerivation = stdenv.mkDerivation;

  packageVersions = import ../lib/packages/version.nix;
  artifactLib = import ../lib/packages/artifacts.nix {};
  runtimeDependencySupport = import ../lib/packages/runtime-dependencies.nix;
  phases = import ../stdenv/phases.nix;

  companions = import ./build-support/_companions.nix {
    inherit lib stdenv resolvedBuildPackages callPackage packageVersions artifactLib;
  };
  inherit
    (companions)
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

  # Keep public compiler and language-toolchain attrs on their ordinary
  # outputs. Some recipes name target libraries as runtime inputs, so merely
  # disabling wrappers on their final derivation is not enough to preserve
  # the whole ladder's identity.
  isToolchainName = name:
    builtins.elem name ["gcc" "gcc-libs" "binutils" "bazel-bootstrap" "openjdk-bootstrap"]
    || builtins.match "(rust|go|llvm|openjdk|bazel)(-.*)?" name != null;

  cargoArtifactsSupport = import ./build-support/_cargo-artifacts.nix {
    inherit lib mkDerivation;
  };

  # The selected OCI backend owns its artifact constructors. Package recipes
  # receive this API through callPackage instead of importing backend-private
  # implementation files or rebuilding the tool splice themselves.
  mkOciTools = {
    buildPackages ? resolvedBuildPackages,
    mkReferenceGraph ?
      lib.build.referenceGraph {
        inherit (buildPackages) mkDerivation coreutils jq;
      },
  }:
    import ./containers/_aos-oci-backend/oci {
      inherit lib mkReferenceGraph;
      runArtifact = lib.build.runArtifact {pkgs = buildPackages;};
      deploymentChecker = buildPackages.aos-deployment-check;
      inherit (buildPackages) mkDerivation coreutils findutils gzip jq tar;
    };
  ociTools =
    (mkOciTools {})
    // {
      # Container root trees (`pkgs.aos-sandbox-base`, `pkgs.mkSandboxBase`)
      # are target-platform package outputs rather than host-side OCI archive
      # helpers. Bind `mkDerivation` to the target package set while keeping
      # build tools on `resolvedBuildPackages` so cross builds stamp
      # `targetSystem` and `nix-support/aos-target-platform` with
      # `stdenv.hostPlatform.system`.
      mkContainerRoot = import ./containers/_aos-oci-backend/container/root-tree.nix {
        inherit lib mkDerivation;
        inherit (resolvedBuildPackages) coreutils findutils jq;
      };
    };
  mkOciMultiPlatformContainer = args:
    import ./containers/_aos-oci-backend/container/multi-platform.nix (
      args
      // {
        inherit lib;
        pkgs = self;
        oci = ociTools;
      }
    );
  mkOciPackageEvidence = {packageSet ? self, ...} @ args:
    import ./containers/_aos-oci-backend/container/package-source-map.nix (
      (builtins.removeAttrs args ["packageSet"])
      // {
        inherit lib;
        pkgs = packageSet;
      }
    );
  mkSandboxBase = import ./system/_aos-sandbox-guest/mk-sandbox-base.nix {
    inherit lib ociTools;
    pkgs = self;
  };

  # Use stdenv's mkDerivation (includes cc-wrapper and tools in PATH),
  # wrapped to inject nuke-references into every package's buildDeps so
  # the scrubPhase from lib/derivations can rewrite build-toolchain
  # store paths out of the output.
  mkDerivation = args: let
    release = packageVersions.normalize (args.version or "0");
    publicRuntimeDeps = runtimeDependencySupport.packages (args.runtimeDeps or []);
    packageName =
      args.catalogName
      or args.pname
      or args.name
      or (throw "mkDerivation: package must set pname or name");
    packagePlatformSupport =
      if (args.platformSupport or null) == null
      then null
      else lib.packagePlatform.normalize "package '${packageName}' platformSupport" args.platformSupport;
    moduleArtifact = import ../lib/packages/module-source.nix {
      name = packageName;
      source = args.module or null;
    };
    moduleDeps = args.moduleDeps or [];
    authoredProbe = authoredSmokeTest packageName args;
    checkedSmokeTest =
      if authoredProbe == null
      then null
      else lib.qualification.normalizePackageProbe authoredProbe;
    qualificationMetadata =
      if checkedSmokeTest == null
      then {}
      else
        qualificationArtifactsFor (drv
          // {
            catalogName = packageName;
            version = release.version;
            smokeTest = checkedSmokeTest;
            inherit moduleDeps;
            buildDeps = args.buildDeps or [];
            runtimeDeps = runtimeDependencySupport.inputs (args.runtimeDeps or []);
            propagatedDeps = args.propagatedDeps or [];
          });
    nativeArtifacts =
      if args ? abilities || args ? configModule
      then throw "Package '${packageName}' must migrate to module/moduleDeps."
      else nativeArtifactsFor (result // {runtimeDeps = publicRuntimeDeps;});
    crossFixupPhase =
      if stdenv.hostPlatform.objectFormat == "macho"
      then phases.darwinCrossFixupPhase
      else phases.crossElfFixupPhase;
    crossPhases = builtins.map (
      phase:
        if
          builtins.isAttrs phase
          && (phase._aosStandardFixup or false)
        then crossFixupPhase
        else phase
    ) (args.phases or []);
    cacheCCompilers =
      (sharedAccacheDir != null || sharedAccacheReapiSocket != null)
      && sharedAccacheStateDir != null
      && (args.cacheCCompilers or false)
      && (args.sharedBuildCache or true)
      && !isToolchainName packageName;
    cCompilerCacheEnvironment = mkAccacheEnvironment {
      compilers = {
        "${builtins.unsafeDiscardStringContext (toString stdenv.cc)}/bin/cc" = "c";
        "${builtins.unsafeDiscardStringContext (toString stdenv.cc)}/bin/gcc" = "c";
        "${builtins.unsafeDiscardStringContext (toString stdenv.cc)}/bin/c++" = "c";
        "${builtins.unsafeDiscardStringContext (toString stdenv.cc)}/bin/g++" = "c";
      };
      roots =
        [stdenv.cc]
        ++ builtins.map spliceBuildDependency (args.buildDeps or [])
        ++ runtimeDependencySupport.inputs (args.runtimeDeps or [])
        ++ (args.propagatedDeps or []);
      cacheDir = sharedAccacheDir;
      stateDir = sharedAccacheStateDir;
      reapiSocket = sharedAccacheReapiSocket;
      llvmOptions = args.accacheLlvmOptions or {};
    };
    lowerArgs =
      (builtins.removeAttrs args ["abilities" "module" "moduleDeps" "catalogName" "platformSupport" "smokeTest" "configModule" "sharedBuildCache" "cacheCCompilers" "accacheLlvmOptions" "outputPackages"])
      // lib.optionalAttrs (args ? version) {inherit (release) version;}
      // lib.optionalAttrs cacheCCompilers (builtins.removeAttrs cCompilerCacheEnvironment ["RUSTC_WRAPPER"])
      // lib.optionalAttrs (
        sharedAccacheReapiSocket
        != null
        && args ? ACCACHE_MANIFEST
        && !(args ? ACCACHE_REAPI_SOCKET)
      ) {
        ACCACHE_REAPI_SOCKET = sharedAccacheReapiSocket;
      }
      // {
        meta =
          (args.meta or {})
          // {
            maintainers = args.meta.maintainers or defaultMaintainers;
          };
        buildDeps =
          builtins.map spliceBuildDependency (args.buildDeps or [])
          ++ [resolvedBuildPackages.nuke-references];
        runtimeDeps = runtimeDependencySupport.inputs (args.runtimeDeps or []);
        passthru = args.passthru or {};
      }
      // lib.optionalAttrs (
        args
        ? phases
        && stdenv.buildPlatform.system != stdenv.hostPlatform.system
      ) {
        phases = crossPhases;
      };
    drv = rawMkDerivation lowerArgs;
    deploymentAttrs =
      {
        catalogName = packageName;
        runtimeDeps = artifactLib.dependencyValues publicRuntimeDeps;
        inherit (release) versionRequirement;
        inherit moduleDeps;
        inherit (nativeArtifacts) deployment documentation deploymentArtifact documentationArtifact;
        targetSystem = stdenv.hostPlatform.system;
        outputPackages = args.outputPackages or {};
      }
      // lib.optionalAttrs (moduleArtifact != null) {
        module = moduleArtifact;
      }
      // lib.optionalAttrs (checkedSmokeTest != null) {
        smokeTest = checkedSmokeTest;
        inherit (qualificationMetadata) qualificationDocument qualificationArtifact;
      };
    platformAttrs = lib.optionalAttrs (packagePlatformSupport != null) {
      platformSupport = packagePlatformSupport;
    };
    secondaryOutputAttrs = builtins.listToAttrs (
      builtins.map (outputName: {
        name = outputName;
        value = let
          selected =
            addBuilderOverrides
            (updatedArgs: builtins.getAttr outputName (mkDerivation updatedArgs))
            args
            (
              (builtins.getAttr outputName drv)
              // {
                pname = args.pname or packageName;
                meta = drv.meta or {};
              }
              // lib.optionalAttrs (args ? version) {inherit (release) version;}
              // deploymentAttrs
              // platformAttrs
              // secondaryOutputAttrs
              // {${drv.outputName} = result;}
              // nativeArtifactsFor (selected // {runtimeDeps = publicRuntimeDeps;})
            );
        in
          selected;
      }) (builtins.filter (outputName: outputName != drv.outputName) drv.outputs)
    );
    result = drv // secondaryOutputAttrs // {${drv.outputName} = result;} // deploymentAttrs // platformAttrs;
  in
    if args ? versionRequirement || args ? moduleCompatibility
    then throw "Package compatibility is derived from version; versionRequirement and moduleCompatibility cannot be authored."
    else builtins.deepSeq checkedSmokeTest (addBuilderOverrides mkDerivation args result);

  # The stdenv cc-wrapper provides gcc/g++/ld/ar/etc.
  bootstrapTools =
    withDistributionMeta {
      description = "AOS bootstrap compiler and core build tools";
      license = "GPL-3.0-or-later WITH GCC-exception-3.1";
    }
    stdenv.cc;

  languageBuilders = import ./build-support/_language-builders.nix {
    inherit
      lib
      stdenv
      self
      resolvedBuildPackages
      ordinaryToolchainPackages
      mkDerivation
      rawMkDerivation
      bootstrapTools
      phases
      packageVersions
      runtimeDependencySupport
      spliceBuildDependency
      isToolchainName
      aosWorkspaceSliceFor
      sharedGoCacheDir
      sharedBazelCacheDir
      sharedBazelRemoteSocket
      sharedBazelRemoteExec
      sharedRustTargetDir
      sharedRustIncremental
      sharedAccacheDir
      sharedAccacheStateDir
      ;
  };
  mkAccacheEnvironment = args:
    languageBuilders.mkAccacheEnvironment (
      lib.optionalAttrs (sharedAccacheReapiSocket != null) {
        reapiSocket = sharedAccacheReapiSocket;
      }
      // args
    );
  inherit
    (languageBuilders)
    fetchCargoDeps
    fetchCargoVendor
    fetchGoModules
    fetchNpmDeps
    fetchBazelDeps
    addBuilderOverrides
    mkCargoPackage
    mkAosCargoPackage
    mkCargoArtifacts
    mkCargoNextestCheck
    mkGoPackage
    mkBazelPackage
    mkAutotoolsPackage
    mkCmakePackage
    mkMesonPackage
    mkPythonPackage
    ;

  # callPackage: import a package file and auto-fill its arguments from `self`.
  callPackage = path: overrides: let
    fn = import path;
    auto = builtins.intersectAttrs (builtins.functionArgs fn) (
      packageArgumentScope
      // {
        inherit mkDerivation fetchurl fetchgit mkUpstream mkGithubUpstream mkManualUpstream callPackage;
        inherit withQualification;
      }
    );
  in
    fn (auto // overrides);

  trivialBuilders = callPackage ./build-support/_trivial-builders.nix {};

  # Shared multi-package sources.
  linuxSource = import ./kernel/_source.nix {inherit fetchurl mkManualUpstream;};
  kubeSource = import ./kubernetes/_source.nix {inherit fetchurl;};
  kubeedgeSource = import ./kubernetes/_kubeedge-source.nix {inherit fetchurl;};

  # Runtime Rust packages share the workspace-only source and vendor closure.
  aosWorkspaceIntegrationSource = import ./tools/aos/_workspace-source.nix {
    inherit lib;
    includeIntegrationInputs = true;
  };
  aosWorkspaceSliceFor = args:
    import ./tools/aos/_workspace-slice.nix {
      inherit lib;
      cargoFlags = args.cargoFlags or "";
      cargoTestFlags =
        if args.doCheck or true
        then args.cargoTestFlags or ""
        else "";
      cargoBuildCommands = args.cargoBuildCommands or [];
      includeIntegrationInputs = args.aosWorkspaceIntegrationInputs or false;
    };
  # Vendoring reads the lockfile alone so source edits do not invalidate it.
  aosWorkspaceVendorSource = builtins.path {
    path = ../crates;
    name = "aos-workspace-lockfile";
    filter = path: _: let
      cratesRoot = toString ../crates;
    in
      path == cratesRoot || path == "${cratesRoot}/Cargo.lock";
  };
  aosWorkspaceVendor = fetchCargoVendor {
    src = aosWorkspaceVendorSource;
    name = "aos-workspace-vendor";
    sourceRoot = "source";
    hash = "sha256-+YD2yNNpdJ0sHj3aklQe0lu6/jj1UdOUMIlFtUTe4eo=";
  };

  # Auto-discover package recipes and their source-owner paths in a single
  # directory walk, skipping default.nix and _-prefixed files/directories.
  discoverPackageEntries = let
    root = (builtins.toString ./.) + "/";

    mergeDisjoint = left: right: let
      collisions = builtins.filter (name: left ? ${name}) (builtins.attrNames right);
    in
      if collisions != []
      then let
        name = builtins.head collisions;
      in
        throw "Duplicate package recipe '${name}': '${left.${name}.owner}' collides with '${right.${name}.owner}'."
      else left // right;

    walk = dir: let
      entries = builtins.readDir dir;
      names = builtins.attrNames entries;

      nixFiles =
        builtins.filter (
          name:
            entries.${name}
            == "regular"
            && lib.hasSuffix ".nix" name
            && name != "default.nix"
            && builtins.substring 0 1 name != "_"
        )
        names;

      subdirs =
        builtins.filter (
          name: entries.${name} == "directory" && builtins.substring 0 1 name != "_"
        )
        names;

      fileEntries = builtins.listToAttrs (
        builtins.map (name: let
          pkgName = lib.removeSuffix ".nix" name;
          path = dir + "/${name}";
        in {
          name = pkgName;
          value = {
            name = pkgName;
            inherit path;
            owner = "pkgs/${lib.removePrefix root (builtins.toString path)}";
          };
        })
        nixFiles
      );

      subdirEntries =
        builtins.foldl' (
          acc: subdir: mergeDisjoint acc (walk (dir + "/${subdir}"))
        ) {}
        subdirs;
    in
      mergeDisjoint fileEntries subdirEntries;
  in
    walk;

  discoveredPackageEntries = discoverPackageEntries ./.;

  discoveredPackages = builtins.mapAttrs (pkgName: entry: let
    fnArgs = builtins.functionArgs (import entry.path);
    acceptsCatalogIdentity =
      fnArgs
      ? mkDerivation
      || fnArgs ? mkGoPackage
      || fnArgs ? mkAutotoolsPackage
      || fnArgs ? mkCmakePackage
      || fnArgs ? mkMesonPackage
      || fnArgs ? mkPythonPackage;
    package = callPackage entry.path {};
  in
    if !acceptsCatalogIdentity
    then package
    else if package ? overrideAttrs
    then package.overrideAttrs {catalogName = pkgName;}
    else throw "discovered package '${pkgName}.nix' cannot receive its catalog identity")
  discoveredPackageEntries;

  outputPackageDeclarations = import ../lib/packages/discover-output-packages.nix {root = ./.;};

  discoveredPackageOwners =
    builtins.mapAttrs (_: entry: entry.owner) discoveredPackageEntries
    // builtins.mapAttrs (_: declaration: "pkgs/${lib.removePrefix ((builtins.toString ./.) + "/") (builtins.toString declaration.recipe)}")
    outputPackageDeclarations;

  outputPackages = builtins.mapAttrs (name: declaration: let
    package = self.${declaration.owner};
    definition =
      package.outputPackages.${name}
      or (throw "Package '${declaration.owner}' lacks declared subpackage '${name}'.");
  in
    if discoveredPackages ? ${name} || definition.output != declaration.output
    then throw "Subpackage '${name}' collides with a package or differs from its declared output."
    else
      import ../lib/packages/output-packages.nix {
        inherit name package definition withNativeArtifacts withQualification;
      })
  outputPackageDeclarations;

  stdenvPackages = import ./build-support/_stdenv-packages.nix {
    inherit
      lib
      stdenv
      self
      buildPackages
      resolvedBuildPackages
      discoveredPackages
      callPackage
      mkDerivation
      rawMkDerivation
      fetchurl
      withQualification
      withDistributionMeta
      withDefaultMaintainers
      withPlatformSupport
      withBootstrapPublication
      ;
  };

  uncheckedPackageNames = builtins.attrNames (
    discoveredPackages
    // outputPackages
    // {
      nuke-references = null;
      qemu-crucible = null;
      qemu-crucible-reference = null;
      crucible-controller = null;
      git-minimal = null;
      gcc = null;
      glibc = null;
      binutils = null;
      cc = null;
      gccUnwrapped = null;
      getent = null;
      bash = null;
      coreutils = null;
      gnumake = null;
      sed = null;
      grep = null;
      findutils = null;
      gawk = null;
      diffutils = null;
      tar = null;
      gzip = null;
      patch = null;
    }
  );
  allPackageNames = assert platformSupport.validate uncheckedPackageNames; uncheckedPackageNames;
  packageNames = platformSupport.targetPackageNames stdenv.hostPlatform.system allPackageNames;
  targetPackageNamesFor = targetSystem:
    platformSupport.targetPackageNames targetSystem allPackageNames;
  targetPackagesFor = targetSystem:
    builtins.mapAttrs platformSupport.annotate (
      platformSupport.selectTargetPackages targetSystem self allPackageNames
    );
  maintenanceInventory = import ./build-support/_maintenance-inventory.nix {
    inherit lib stdenv self platformSupport packageNames discoveredPackageOwners;
  };

  bazelSupport = import ./build-support/_bazel {
    inherit lib aosWorkspaceVendor addBuilderOverrides sharedBazelCacheDir sharedBazelRemoteSocket sharedBazelRemoteExec;
    pkgs = self;
  };

  self =
    {
      inherit sharedImageCacheDir;

      # --- Plumbing ---
      inherit mkDerivation fetchurl mkUpstream mkGithubUpstream mkManualUpstream lib packageNames allPackageNames;
      inherit maintenanceInventory;
      inherit platformSupport targetPackageNamesFor targetPackagesFor;
      inherit mkAccacheEnvironment;
      inherit (bazelSupport) mkAosBazelToolchains mkAosBazelCrossToolchains mkAosBazelBpfTools mkAosBazelNativeLibraries mkAosBazelStaticLibraries mkAosBazelRuntimeTools;
      inherit (bazelSupport) aosBazelToolchains aosBazelCrates aosBazelRepositories;
      inherit (bazelSupport) mkAosBazelWorkspace mkAosBazelBuild mkAosBazelPackage mkAosBazelCheck;
      inherit (bazelSupport) aosBazelWorkspace mkAosBazelShell aosBazelLauncher;
      inherit mkCargoPackage mkAosCargoPackage mkCargoArtifacts mkCargoNextestCheck mkGoPackage mkBazelPackage mkAutotoolsPackage mkCmakePackage mkMesonPackage mkPythonPackage;
      inherit mkOciTools ociTools mkOciMultiPlatformContainer mkOciPackageEvidence mkSandboxBase;
      inherit callPackage;
      inherit (lib) mkShell;
      inherit (cargoArtifactsSupport) mkCargoDummySource;
      inherit fetchCargoDeps fetchCargoVendor fetchGoModules fetchNpmDeps fetchBazelDeps;
      inherit bootstrapTools;
      buildPackages = resolvedBuildPackages;
      hostPackages = self;
      targetPackages = resolvedTargetPackages;
      inherit spliceBuildDependency;
      fakeHash = lib.fakeHash;
      inherit stdenv;
    }
    // discoveredPackages
    // outputPackages
    // {
      # --- Explicit overrides for packages needing non-standard arguments ---
      glibWithIntrospection = callPackage ./libs/glib.nix {
        enableIntrospection = true;
        gobject-introspection = self.gobject-introspection;
      };
      kernel-interface = callPackage ./kernel/kernel-interface.nix {};
      linux = callPackage ./kernel/linux.nix {inherit linuxSource;};
      linuxWith = extraConfig:
        callPackage ./kernel/linux.nix {inherit linuxSource extraConfig;};
      linuxFixtureWith = extraConfig:
        callPackage ./kernel/linux.nix {
          inherit linuxSource extraConfig;
          enforceRequiredConfig = false;
          mergeDefaultConfigFragments = false;
        };
      linux-headers = callPackage ./kernel/linux-headers.nix {inherit linuxSource;};
      zfsForKernel = kernel:
        callPackage ./filesystem/zfs.nix {inherit kernel;};
      nvidiaOpenForKernel = kernel:
        callPackage ./kernel/nvidia-open.nix {inherit kernel;};
      crucible-controller = callPackage ./tools/crucible/crucible.nix {
        controllerOnly = true;
      };
      sqliteStatic = callPackage ./db/sqlite.nix {enableStatic = true;};
      git-minimal = callPackage ./tools/git.nix {minimal = true;};
      kubelet = callPackage ./kubernetes/kubelet.nix {inherit kubeSource;};
      kubectl = callPackage ./kubernetes/kubectl.nix {inherit kubeSource;};
      cloudcore = callPackage ./kubernetes/cloudcore.nix {inherit kubeedgeSource;};
      edgecore = callPackage ./kubernetes/edgecore.nix {inherit kubeedgeSource;};
    }
    // stdenvPackages
    // {
      inherit
        (trivialBuilders)
        writeTextFile
        writeShellScriptBin
        runtimeShell
        runCommand
        ;
    }
    // lib.optionalAttrs (anySharedCache && ordinaryToolchainPackages != null) (
      builtins.listToAttrs (
        builtins.map (name: {
          inherit name;
          value = ordinaryToolchainPackages.${name};
        }) (builtins.filter isToolchainName (builtins.attrNames ordinaryToolchainPackages))
      )
    );
in
  self
