##! Packages the shared `aos_qualification` Python support module for sandboxed runners.
{pkgs}: let
  native = pkgs.buildPackages;
in
  native.runCommand "aos-qualification-python-support" {} ''
    mkdir -p \
      "$out/share/aos-release/aos_qualification/image" \
      "$out/share/aos-release/aos_qualification/ability"

    cp ${./__init__.py} "$out/share/aos-release/aos_qualification/__init__.py"
    cp ${./common.py} "$out/share/aos-release/aos_qualification/common.py"
    cp ${./nar.py} "$out/share/aos-release/aos_qualification/nar.py"
    cp ${./package_closure.py} "$out/share/aos-release/aos_qualification/package_closure.py"
    cp ${./package_probe.py} "$out/share/aos-release/aos_qualification/package_probe.py"
    cp ${./scenario.py} "$out/share/aos-release/aos_qualification/scenario.py"

    cp ${./image/__init__.py} "$out/share/aos-release/aos_qualification/image/__init__.py"
    cp ${./image/archives.py} "$out/share/aos-release/aos_qualification/image/archives.py"
    cp ${./image/checks.py} "$out/share/aos-release/aos_qualification/image/checks.py"
    cp ${./image/env.py} "$out/share/aos-release/aos_qualification/image/env.py"
    cp ${./image/recovery.py} "$out/share/aos-release/aos_qualification/image/recovery.py"
    cp ${./image/scenario.py} "$out/share/aos-release/aos_qualification/image/scenario.py"
    cp ${./image/transition.py} "$out/share/aos-release/aos_qualification/image/transition.py"
    cp ${./image/vm.py} "$out/share/aos-release/aos_qualification/image/vm.py"
    cp ${./image/workload.py} "$out/share/aos-release/aos_qualification/image/workload.py"

    cp ${./ability/__init__.py} "$out/share/aos-release/aos_qualification/ability/__init__.py"
    cp ${./ability/artifact_validation.py} "$out/share/aos-release/aos_qualification/ability/artifact_validation.py"
    cp ${./ability/checks.py} "$out/share/aos-release/aos_qualification/ability/checks.py"
    cp ${./ability/cohort_validation.py} "$out/share/aos-release/aos_qualification/ability/cohort_validation.py"
    cp ${./ability/env.py} "$out/share/aos-release/aos_qualification/ability/env.py"
    cp ${./ability/guest.py} "$out/share/aos-release/aos_qualification/ability/guest.py"
    cp ${./ability/machine.py} "$out/share/aos-release/aos_qualification/ability/machine.py"
    cp ${./ability/predecessor_binding.py} "$out/share/aos-release/aos_qualification/ability/predecessor_binding.py"
    cp ${./ability/reporting.py} "$out/share/aos-release/aos_qualification/ability/reporting.py"
    cp ${./ability/scenario.py} "$out/share/aos-release/aos_qualification/ability/scenario.py"
    cp ${./ability/validation.py} "$out/share/aos-release/aos_qualification/ability/validation.py"

    PYTHONPYCACHEPREFIX="$TMPDIR/aos-qualification-pycache" \
      ${native.python3}/bin/python3 -m py_compile \
      "$out/share/aos-release/aos_qualification"/*.py \
      "$out/share/aos-release/aos_qualification/image"/*.py \
      "$out/share/aos-release/aos_qualification/ability"/*.py

    bytecode="$(${native.findutils}/bin/find "$out" \
      \( -type d -name __pycache__ -o -type f \
      \( -name '*.pyc' -o -name '*.pyo' \) \) -print -quit)"
    if [ -n "$bytecode" ]; then
      echo "Python bytecode escaped into aos_qualification support: $bytecode" >&2
      exit 1
    fi
  ''
