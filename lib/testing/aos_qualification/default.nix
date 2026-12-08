##! Packages the shared `aos_qualification` Python support module for sandboxed runners.
{pkgs}: let
  native = pkgs.buildPackages;
in
  native.runCommand "aos-qualification-python-support" {} ''
    mkdir -p "$out/share/aos-release/aos_qualification"
    cp ${./__init__.py} "$out/share/aos-release/aos_qualification/__init__.py"
    cp ${./common.py} "$out/share/aos-release/aos_qualification/common.py"
    cp ${./nar.py} "$out/share/aos-release/aos_qualification/nar.py"
    cp ${./scenario.py} "$out/share/aos-release/aos_qualification/scenario.py"

    PYTHONPYCACHEPREFIX="$TMPDIR/aos-qualification-pycache" \
      ${native.python3}/bin/python3 -m py_compile \
      "$out/share/aos-release/aos_qualification/__init__.py" \
      "$out/share/aos-release/aos_qualification/common.py" \
      "$out/share/aos-release/aos_qualification/nar.py" \
      "$out/share/aos-release/aos_qualification/scenario.py"

    bytecode="$(${native.findutils}/bin/find "$out" \
      \( -type d -name __pycache__ -o -type f \
      \( -name '*.pyc' -o -name '*.pyo' \) \) -print -quit)"
    if [ -n "$bytecode" ]; then
      echo "Python bytecode escaped into aos_qualification support: $bytecode" >&2
      exit 1
    fi
  ''
