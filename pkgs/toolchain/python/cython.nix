##! Cython — C extensions for Python
{
  lib,
  mkPythonPackage,
  fetchurl,
  python3,
  setuptools,
}: let
  version = "3.0.12";
in
  mkPythonPackage {
    platformSupport = lib.packagePlatform.presets.linuxAndDarwinToolchain;
    pname = "cython";
    smokeTest = lib.qualification.commandProbe {
      "primary" = {
        "artifacts" = [];
        "expected" = "Cython emits a C extension implementation for the declared module.";
        "files" = {
          "probe.pyx" = "cpdef int add(int left, int right):\n    return left + right\n";
        };
        "input" = "A typed Cython function adding two C integers.";
        "operation" = "Translate the module to C and inspect its generated initialization entry point.";
        "steps" = [
          {
            "argv" = [
              "@out@/bin/cython"
              "--3str"
              "--output-file"
              "probe.c"
              "probe.pyx"
            ];
            "exit_code" = 0;
            "stderr" = {
              "exact" = "";
            };
            "stdout" = {
              "exact" = "";
            };
          }
          {
            "argv" = [
              "@python@"
              "-c"
              "from pathlib import Path; source = Path('probe.c').read_text(); assert 'PyInit_probe' in source; print('cython generation passed')"
            ];
            "exit_code" = 0;
            "stderr" = {
              "exact" = "";
            };
            "stdout" = {
              "exact" = "cython generation passed\n";
            };
          }
        ];
      };
      "badInput" = {
        "artifacts" = [];
        "expected" = "Cython rejects the syntax error with status 1.";
        "files" = {
          "invalid.pyx" = "cpdef int broken(int):\n    return 42\n";
        };
        "input" = "A Cython function declaration with a missing parameter name.";
        "operation" = "Translate the malformed module to C.";
        "steps" = [
          {
            "argv" = [
              "@out@/bin/cython"
              "--3str"
              "--output-file"
              "invalid.c"
              "invalid.pyx"
            ];
            "exit_code" = 1;
            "observes_rejection" = true;
            "stdout" = {
              "exact" = "";
            };
          }
        ];
      };
    };

    version = "=${version}";

    src = fetchurl {
      urls = [
        "https://files.pythonhosted.org/packages/source/C/Cython/cython-${version}.tar.gz"
      ];
      hash = "sha256-uYi7KXznbGceKMl9AXuVQRAQ98d/pmI90LtH7tGu4bw=";
    };

    pythonDeps = [setuptools];

    # Direct copy install — Cython is installed as pure Python (without
    # compiling its own .pyx extensions) to avoid bootstrapping problems.
    # The pure-Python fallback works fine for compiling other packages.
    installModules = [
      "Cython"
      "pyximport"
      "cython.py"
    ];
    distInfo = {
      name = "Cython";
      installer = true;
      topLevel = "Cython\npyximport\ncython";
    };

    postInstall = ''
      mkdir -p "$out/bin"

      # Each console script resolves its own modules without requiring
      # an activated Python profile or caller-provided PYTHONPATH.
      for script in cython cythonize cygdb; do
        if [ -f "bin/$script" ]; then
          {
            printf '#!%s/bin/python3\n' ${python3}
            printf 'import sys\nsys.path.insert(0, "%s")\n' "$site"
            tail -n +2 "bin/$script"
          } > "$out/bin/$script"
          chmod +x "$out/bin/$script"
        fi
      done
    '';

    meta = {
      description = "Cython — C extensions compiler for Python";
      homepage = "https://cython.org/";
      license = "Apache-2.0";
    };
  }
