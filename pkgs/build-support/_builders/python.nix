##! pkgs/build-support/_builders/python.nix — Python package builder.
{
  lib,
  stdenv,
  self,
  resolvedBuildPackages,
  mkDerivation,
  packageVersions,
  mkMesonPackage,
  common,
}: let
  inherit (common) joinFlags mkUnpackPhase addBuilderOverrides;

  pythonSpecificAttrs = [
    "python"
    "buildPython"
    "buildMode"
    "sourceRoot"
    "postUnpack"
    "unpackCmd"
    "extraBuildDeps"
    "buildPythonDeps"
    "pythonDeps"
    "installModules"
    "licenseFiles"
    "distInfo"
    "setupFlags"
    "crossExtension"
    "postInstall"
    "installCheck"
    "crossInstallCheck"
    "doCheck"
    "checkPhase"
    "mesonFlags"
    "mesonBuildType"
    "mesonLibdir"
    "mesonTestFlags"
    "doCrossCheck"
  ];

  pythonVersionFor = python: let
    parts = builtins.match "([0-9]+\\.[0-9]+).*" (python.version or "");
  in
    if parts != null
    then builtins.head parts
    else throw "mkPythonPackage: could not parse major.minor from python version '${python.version or ""}'";

  mkPythonPackage = args: let
    python = args.python or self.python3;
    buildPython = args.buildPython or resolvedBuildPackages.python3;
    pythonMajorMinor = pythonVersionFor python;
    sitePackages = "lib/python${pythonMajorMinor}/site-packages";
    buildMode = args.buildMode or "copy";
    pname = args.pname or (throw "mkPythonPackage: pname required");
    pythonDeps = args.pythonDeps or [];
    buildPythonDeps = args.buildPythonDeps or [];
    installModules = args.installModules or [];
    licenseFiles = args.licenseFiles or [];
    distInfo = args.distInfo or null;
    setupFlags = joinFlags (args.setupFlags or []);
    crossExtension = args.crossExtension or false;
    postInstall = args.postInstall or "";
    installCheck = args.installCheck or "";
    crossInstallCheck = args.crossInstallCheck or "";
    checkPhase = args.checkPhase or null;
    doCheck = args.doCheck or (checkPhase != null);
    doCrossCheck = args.doCrossCheck or false;
    releaseVersion = (packageVersions.normalize (args.version or "0")).version;

    licenseInstallScript = lib.optionalString (licenseFiles != []) ''
      mkdir -p "$out/share/licenses/${pname}"
      ${builtins.concatStringsSep "\n" (map (f: ''cp ${f} "$out/share/licenses/${pname}/"'') licenseFiles)}
    '';

    distInfoScript = lib.optionalString (distInfo != null) (let
      distName = distInfo.name or pname;
      distVersion = distInfo.version or releaseVersion;
      distDir = "$site/${distName}-${distVersion}.dist-info";
      metadataText =
        distInfo.metadata
        or ''
          Metadata-Version: 2.1
          Name: ${distName}
          Version: ${distVersion}
        '';
    in ''
      metadata="${distDir}"
      mkdir -p "$metadata"
      ${
        if distInfo.fromPkgInfo or false
        then ''cp PKG-INFO "$metadata/METADATA"''
        else ''
          cat > "$metadata/METADATA" <<'EOF'
          ${metadataText}
          EOF
        ''
      }
      ${lib.optionalString ((distInfo.licenseFile or null) != null) ''
        cp ${distInfo.licenseFile} "$metadata/"
      ''}
      ${lib.optionalString (distInfo.installer or false) ''
        touch "$metadata/INSTALLER"
      ''}
      ${lib.optionalString ((distInfo.topLevel or null) != null) ''
        printf '%s\n' ${lib.escapeShellArg distInfo.topLevel} > "$metadata/top_level.txt"
      ''}
    '');

    effectiveInstallCheck =
      if stdenv.isCross
      then crossInstallCheck
      else installCheck;

    extensionLinker =
      if stdenv.hostPlatform.isDarwin
      then "$CC -bundle -Wl,-undefined,dynamic_lookup"
      else "$CC -shared";

    crossExtensionEnv = lib.optionalString (crossExtension && stdenv.isCross) ''
      set -- ${python}/lib/python${pythonMajorMinor}/_sysconfigdata_*.py
      test "$#" -eq 1 && test -f "$1"
      export _PYTHON_SYSCONFIGDATA_NAME="$(basename "$1" .py)"
      export _PYTHON_SYSCONFIGDATA_PATH=${python}/lib/python${pythonMajorMinor}
      export _PYTHON_HOST_PLATFORM=${
        if stdenv.hostPlatform.isDarwin
        then "darwin"
        else "linux"
      }-${
        if stdenv.hostPlatform.isAarch64
        then "aarch64"
        else "x86_64"
      }
      export CPPFLAGS="''${CPPFLAGS:-} -I${python}/include/python${pythonMajorMinor}"
      export LDSHARED="${extensionLinker}"
    '';

    setuptoolsDep = resolvedBuildPackages.setuptools;
    setupPythonPath = builtins.concatStringsSep ":" (
      ["${setuptoolsDep}/${sitePackages}"]
      ++ map (d: "${d}/${sitePackages}") buildPythonDeps
    );

    pythonPhases =
      if buildMode == "copy"
      then
        [
          (mkUnpackPhase {
            sourceRoot = args.sourceRoot or null;
            postUnpack = args.postUnpack or "";
            unpackCmd = args.unpackCmd or null;
          })
        ]
        ++ lib.optional (doCheck && (!stdenv.isCross || doCrossCheck)) {
          name = "check";
          script = checkPhase;
        }
        ++ [
          {
            name = "install";
            script = ''
              site="$out/${sitePackages}"
              mkdir -p "$site"
              ${builtins.concatStringsSep "\n" (map (m: ''cp -R ${m} "$site/"'') installModules)}
              ${licenseInstallScript}
              ${distInfoScript}
              ${postInstall}
              ${effectiveInstallCheck}
            '';
          }
        ]
      else if buildMode == "wheel"
      then [
        (mkUnpackPhase {
          sourceRoot = args.sourceRoot or null;
          postUnpack = args.postUnpack or "";
          unpackCmd = args.unpackCmd or null;
        })
        {
          name = "build";
          script = ''
            PYTHONPATH=${setuptoolsDep}/${sitePackages} \
              ${buildPython}/bin/python3 -c \
                'from setuptools.build_meta import build_wheel; build_wheel("dist")'
          '';
        }
        {
          name = "install";
          script = ''
            site="$out/${sitePackages}"
            mkdir -p "$site"
            ${buildPython}/bin/python3 - <<'PY'
            import os
            from pathlib import Path
            from zipfile import ZipFile

            wheel, = Path("dist").glob("*.whl")
            with ZipFile(wheel) as archive:
                archive.extractall(Path(os.environ["out"]) / "${sitePackages}")
            PY
            ${licenseInstallScript}
            ${postInstall}
            ${effectiveInstallCheck}
          '';
        }
      ]
      else if buildMode == "setuptools"
      then
        [
          (mkUnpackPhase {
            sourceRoot = args.sourceRoot or null;
            postUnpack = args.postUnpack or "";
            unpackCmd = args.unpackCmd or null;
          })
          {
            name = "build";
            script = ''
              ${crossExtensionEnv}
              export PYTHONPATH=${setupPythonPath}
              ${buildPython}/bin/python3 setup.py${lib.optionalString (setupFlags != "") " ${setupFlags}"} build
            '';
          }
          {
            name = "install";
            script = ''
              site="$out/${sitePackages}"
              export PYTHONPATH=${setupPythonPath}
              ${buildPython}/bin/python3 setup.py${lib.optionalString (setupFlags != "") " ${setupFlags}"} install --prefix="$out"
              ${licenseInstallScript}
              ${postInstall}
              ${effectiveInstallCheck}
            '';
          }
        ]
        ++ lib.optional (doCheck && (!stdenv.isCross || doCrossCheck)) {
          name = "check";
          script = checkPhase;
        }
      else if buildMode == "custom"
      then
        if builtins.isFunction (args.phases or null)
        then
          args.phases {
            inherit pythonMajorMinor sitePackages python buildPython;
          }
        else args.phases
      else throw "mkPythonPackage (${pname}): unsupported buildMode '${buildMode}'";

    restArgs = removeAttrs args (
      if buildMode == "custom"
      then builtins.filter (a: a != "postInstall") pythonSpecificAttrs
      else pythonSpecificAttrs
    );
  in
    if buildMode == "meson"
    then
      addBuilderOverrides mkPythonPackage args (
        mkMesonPackage (
          (removeAttrs args [
            "python"
            "buildPython"
            "buildMode"
            "buildPythonDeps"
            "pythonDeps"
            "installModules"
            "licenseFiles"
            "distInfo"
            "setupFlags"
            "crossExtension"
            "installCheck"
            "crossInstallCheck"
          ])
          // {
            PYTHON_VERSION = pythonMajorMinor;
            PYTHON_SITE_PACKAGES = sitePackages;
            runtimeDeps = lib.unique ([python] ++ pythonDeps ++ (args.runtimeDeps or []));
            propagatedDeps = lib.unique ([python] ++ pythonDeps ++ (args.propagatedDeps or []));
          }
        )
      )
    else
      addBuilderOverrides mkPythonPackage args (
        mkDerivation (
          restArgs
          // {
            PYTHON_VERSION = pythonMajorMinor;
            PYTHON_SITE_PACKAGES = sitePackages;
            buildDeps =
              [buildPython]
              ++ lib.optional (buildMode == "wheel" || buildMode == "setuptools") setuptoolsDep
              ++ buildPythonDeps
              ++ (args.extraBuildDeps or [])
              ++ (args.buildDeps or []);
            runtimeDeps = lib.unique ([python] ++ pythonDeps ++ (args.runtimeDeps or []));
            propagatedDeps = lib.unique ([python] ++ pythonDeps ++ (args.propagatedDeps or []));
            phases = pythonPhases;
          }
        )
      );
in {
  inherit mkPythonPackage;
}
