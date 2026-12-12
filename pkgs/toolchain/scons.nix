##! SCons — Python-based software construction tool
{
  mkPythonPackage,
  fetchurl,
  bash,
  python3,
  stdenv,
}: let
  version = "4.10.1";
in
  mkPythonPackage {
    platformSupport = {
      build = [
        {
          abi = ["gnu"];
          os = ["linux"];
        }
      ];
      host = [
        {
          abi = ["gnu"];
          cpu = [stdenv.buildPlatform.constraints.cpu];
          os = ["linux"];
        }
      ];
      target = [];
      role = "public-package";
    };

    pname = "scons";
    inherit version;
    src = fetchurl {
      urls = ["https://files.pythonhosted.org/packages/source/s/scons/scons-${version}.tar.gz"];
      hash = "sha256-mcDpSkKiwRgvpoWbC+aXlT2we6k27MmBeuDSGM7SCxU=";
    };

    buildMode = "setuptools";
    runtimeDeps = [bash];
    licenseFiles = ["LICENSE"];

    postInstall = ''
      for program in scons sconsign scons-configure-cache; do
        mv "$out/bin/$program" "$out/bin/.$program-real"
        cat > "$out/bin/$program" <<EOF
      #!${bash}/bin/bash
      export PYTHONPATH="$site\''${PYTHONPATH:+:\$PYTHONPATH}"
      exec "$out/bin/.$program-real" "\$@"
      EOF
        chmod +x "$out/bin/$program"
      done
    '';

    doCheck = true;
    checkPhase = ''
      PYTHONPATH="$out/$PYTHON_SITE_PACKAGES" "$out/bin/scons" --version
      mkdir package-check
      cd package-check
      cat > SConstruct <<'PY'
      env = Environment()
      env.Command('answer.txt', [], "${python3}/bin/python3 -c 'print(19 + 23)' > $TARGET")
      PY
      PYTHONPATH="$out/$PYTHON_SITE_PACKAGES" "$out/bin/scons" --no-site-dir -Q
      test "$(cat answer.txt)" = 42
    '';

    meta = {
      description = "Python-based dependency-aware software construction tool";
      homepage = "https://scons.org/";
      license = "MIT";
      mainProgram = "scons";
    };
  }
