##! Builds the fixture export archive and self-tested Python support derivations for ability scenarios.
{
  pkgs,
  lib,
}: {
  name,
  fixtureRoots,
  fixtureEvaluations,
  hasNativeOperationSpec,
}: let
  aosQualificationSupport = import ./aos_qualification {inherit pkgs;};

  fixtureGraph =
    import ../build/reference-graph.nix {
      inherit lib;
      inherit (pkgs) mkDerivation coreutils jq;
    } {
      rootPaths = fixtureRoots;
      pname = "${name}-fixture-graph";
    };

  fixtureArchiveRoot = pkgs.mkDerivation {
    pname = "${name}-fixture-export";
    version = "1";
    src = null;
    buildDeps = [pkgs.coreutils pkgs.nix pkgs.python3];
    outputChecks.out = {};
    dontStrip = true;
    dontNukeRefs = true;
    phases = [
      {
        name = "export-fixture";
        script = ''
          set -eu

          mkdir -p "$out"
          PYTHONPATH="${aosQualificationSupport}/share/aos-release" \
          PYTHONDONTWRITEBYTECODE=1 \
            ${pkgs.python3}/bin/python3 \
              ${./qualification-fixture-export.py} \
              ${fixtureGraph}/inventory.json \
              "$out/fixture.export" \
              ${pkgs.nix}/bin/nix-store \
              "$TMPDIR/qualification-fixture-export"
          test -s "$out/fixture.export"
          # Preserve the original graph used to verify each streamed NAR. The
          # configured executor registry commits these exact bytes at build time.
          cp ${fixtureGraph}/inventory.json "$out/inventory.json"
          cp ${fixtureEvaluations}/evaluations.json "$out/evaluations.json"

          bytecode="$(${pkgs.findutils}/bin/find "$out" \
            \( -type d -name __pycache__ -o -type f \
            \( -name '*.pyc' -o -name '*.pyo' \) \) -print -quit)"
          if [ -n "$bytecode" ]; then
            echo "Python bytecode escaped into qualification fixture export: $bytecode" >&2
            exit 1
          fi
        '';
      }
    ];
  };

  fixtureArchive = "${fixtureArchiveRoot}/fixture.export";
  fixtureInventoryPath = "${fixtureArchiveRoot}/inventory.json";
  fixtureEvaluationsPath = "${fixtureArchiveRoot}/evaluations.json";

  narSelfReference = pkgs.mkDerivation {
    pname = "qualification-nar-self-reference";
    version = "1";
    src = null;
    outputChecks.out = {};
    dontStrip = true;
    dontNukeRefs = true;
    phases = [
      {
        name = "install";
        script = ''
          set -eu

          mkdir -p "$out"
          printf '%s\n' "$out" > "$out/self-reference"
        '';
      }
    ];
  };

  support = pkgs.writeTextFile {
    name = "${name}-support";
    destination = "/share/aos-release/qualification-image.py";
    text = builtins.readFile ./qualification-image.py;
  };

  nativeImageSupport = pkgs.writeTextFile {
    name = "${name}-native-image-support";
    destination = "/share/aos-release/qualification-native-image.py";
    text = builtins.readFile ./qualification-native-image.py;
    checkPhase = ''
      PYTHONPYCACHEPREFIX=$TMPDIR/qualification-native-image-pycache \
        ${pkgs.buildPackages.python3}/bin/python3 -m py_compile \
          $out/share/aos-release/qualification-native-image.py
      PYTHONPATH="${aosQualificationSupport}/share/aos-release" \
      PYTHONDONTWRITEBYTECODE=1 ${pkgs.buildPackages.python3}/bin/python3 \
        ${./qualification-native-image-self-test.py} \
        $out/share/aos-release/qualification-native-image.py
    '';
  };

  nativeCustodySupport = pkgs.writeTextFile {
    name = "${name}-native-custody-support";
    destination = "/share/aos-release/qualification-native-custody.py";
    text = builtins.readFile ./qualification-native-custody.py;
    checkPhase = ''
      PYTHONPYCACHEPREFIX=$TMPDIR/qualification-native-custody-pycache \
        ${pkgs.buildPackages.python3}/bin/python3 -m py_compile \
        $out/share/aos-release/qualification-native-custody.py
      PYTHONPATH="${aosQualificationSupport}/share/aos-release" \
      PYTHONPYCACHEPREFIX=$TMPDIR/qualification-native-custody-tests \
        ${pkgs.buildPackages.python3}/bin/python3 \
        ${./qualification-native-custody-self-test.py} \
        $out/share/aos-release/qualification-native-custody.py
    '';
  };

  narSupport = pkgs.writeTextFile {
    name = "${name}-nar-support";
    destination = "/share/aos-release/qualification-nar.py";
    text = builtins.readFile ./qualification-nar.py;
    checkPhase = ''
      PYTHONPYCACHEPREFIX=$TMPDIR/qualification-nar-pycache \
        ${pkgs.buildPackages.python3}/bin/python3 -m py_compile \
        $out/share/aos-release/qualification-nar.py

      PYTHONPATH="${aosQualificationSupport}/share/aos-release" \
      PYTHONPYCACHEPREFIX=$TMPDIR/qualification-nar-self-test-pycache \
        ${pkgs.buildPackages.python3}/bin/python3 \
          ${./qualification-nar-self-test.py} \
          $out/share/aos-release/qualification-nar.py \
          ${pkgs.nix}/bin/nix-store \
          ${pkgs.zstd}/bin/zstd \
          ${narSelfReference} \
          $TMPDIR/qualification-nar-self-test

      bytecode="$(${pkgs.findutils}/bin/find "$out" \
        \( -type d -name __pycache__ -o -type f \
        \( -name '*.pyc' -o -name '*.pyo' \) \) -print -quit)"
      if [ -n "$bytecode" ]; then
        echo "Python bytecode escaped into qualification NAR support: $bytecode" >&2
        exit 1
      fi
    '';
  };

  scenario = pkgs.writeTextFile {
    name = "${name}-scenario";
    destination = "/share/aos-release/qualification-ability.py";
    text = builtins.readFile ./qualification-ability.py;
    checkPhase = ''
      PYTHONPYCACHEPREFIX=$TMPDIR/qualification-ability-pycache \
        ${pkgs.buildPackages.python3}/bin/python3 -m py_compile \
        $out/share/aos-release/qualification-ability.py

      bytecode="$(${pkgs.findutils}/bin/find "$out" \
        \( -type d -name __pycache__ -o -type f \
        \( -name '*.pyc' -o -name '*.pyo' \) \) -print -quit)"
      if [ -n "$bytecode" ]; then
        echo "Python bytecode escaped into qualification scenario: $bytecode" >&2
        exit 1
      fi
    '';
  };

  matrixCohortSelfTestPackage = builtins.path {
    path = ./_qualification_native_adapter_self_test;
    name = "qualification-native-adapter-self-test";
    filter = path: type:
      (type == "directory" && baseNameOf path != "__pycache__")
      || lib.hasSuffix ".py" (baseNameOf path);
  };

  matrixCohortSupport = pkgs.runCommand "${name}-native-adapter-cohort-support" {} ''
    mkdir -p $out/share/aos-release
    cp -r ${aosQualificationSupport}/share/aos-release/aos_qualification \
      $out/share/aos-release/aos_qualification
    cp ${./qualification-native-adapter-cohort.py} \
      $out/share/aos-release/qualification-native-adapter-cohort.py
    cp ${../../qualification/providers/native_adapter_evidence.py} \
      $out/share/aos-release/native_adapter_evidence.py
    cp ${../../qualification/providers/native_adapter_evidence_common.py} \
      $out/share/aos-release/native_adapter_evidence_common.py
    cp ${../../qualification/providers/native_adapter_runtime_evidence.py} \
      $out/share/aos-release/native_adapter_runtime_evidence.py

    PYTHONPYCACHEPREFIX=$TMPDIR/qualification-native-adapter-cohort-pycache \
      ${pkgs.buildPackages.python3}/bin/python3 -m py_compile \
      $out/share/aos-release/qualification-native-adapter-cohort.py \
      $out/share/aos-release/native_adapter_evidence.py \
      $out/share/aos-release/native_adapter_evidence_common.py \
      $out/share/aos-release/native_adapter_runtime_evidence.py

    mkdir -p "$TMPDIR/self-test-root"
    cp -r ${matrixCohortSelfTestPackage} \
      "$TMPDIR/self-test-root/_qualification_native_adapter_self_test"
    cp ${../../tests/fleet/_native_activation_evidence_model.py} \
      "$TMPDIR/self-test-root/_native_activation_evidence_model.py"

    PYTHONPATH="$out/share/aos-release:$TMPDIR/self-test-root" \
      PYTHONPYCACHEPREFIX=$TMPDIR/qualification-native-adapter-cohort-test-pycache \
      ${pkgs.buildPackages.python3}/bin/python3 \
      ${./qualification-native-adapter-cohort-self-test.py} \
      $out/share/aos-release/qualification-native-adapter-cohort.py \
      ${../../tests/fleet/native-activation-evidence.py}

  '';

  matrixCohortSupportPath =
    if !hasNativeOperationSpec
    then ""
    else "${matrixCohortSupport}/share/aos-release/qualification-native-adapter-cohort.py";
in {
  inherit
    aosQualificationSupport
    fixtureArchive
    fixtureArchiveRoot
    fixtureInventoryPath
    fixtureEvaluationsPath
    support
    nativeImageSupport
    nativeCustodySupport
    narSupport
    scenario
    matrixCohortSupport
    matrixCohortSupportPath
    ;
}
