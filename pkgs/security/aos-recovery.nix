##! aos-recovery — bounded console application for the signed recovery initrd
{
  lib,
  mkDerivation,
  buildPackages,
  jq,
  rust,
  stdenv,
}: let
  identitySource = ../../crates/boot/aos-boot-identity;
  mediaSource = ../../crates/boot/aos-boot-media;
  recoverySource = ../../crates/boot/aos-recovery;

  # The build compiler carries the target standard library; rustc still needs
  # an explicit target and linker because these recipes do not use Cargo.
  buildRust =
    if stdenv.isCross
    then rust.passthru.buildTool
    else rust;
  buildJq =
    if stdenv.isCross
    then buildPackages.jq
    else jq;
  rustcCommand =
    if stdenv.isCross
    then "${buildRust}/bin/rustc --target ${stdenv.hostPlatform.config} -C linker=${stdenv.cc}/bin/cc"
    else "rustc";
in
  mkDerivation {
    platformSupport = lib.packagePlatform.presets.linuxPublic;
    pname = "aos-recovery";
    smokeTest = lib.qualification.pythonScriptProbe {
      primary = {
        input = "The staged recovery executable.";
        operation = "Verify its executable format and bounded console identity.";
        expected = "The package contains the recovery console executable used by the boot scenario.";
        script = "import pathlib\nbinary = pathlib.Path(\"@out@/bin/aos-recovery\").read_bytes()\nassert binary.startswith(bytes([0x7f]) + b\"ELF\")\nassert b\"AOS signed recovery environment\" in binary\nprint(\"aos-recovery identity passed\")\n";
        stdout = "aos-recovery identity passed\n";
      };
      badInput = {
        input = "A request for an undeclared recovery helper.";
        operation = "Resolve the absent helper beneath the staged output.";
        expected = "The package exposes only its declared recovery executable.";
        script = "import pathlib, sys\nif pathlib.Path(\"@out@/bin/aos-recovery-shell\").exists():\n    raise SystemExit(2)\nsys.stderr.write(\"undeclared recovery helper rejected\\n\")\nraise SystemExit(7)\n";
        stderr = "undeclared recovery helper rejected\n";
      };
    };

    version = "0.1.0";
    src = recoverySource;

    buildDeps = [buildRust buildJq];
    runtimeDeps = [];
    propagatedDeps = [];

    phases = [
      {
        name = "build";
        script = ''
          ${rustcCommand} --edition=2024 \
            --crate-name aos_boot_identity \
            --crate-type rlib \
            ${identitySource}/src/lib.rs \
            -o libaos_boot_identity.rlib
          ${rustcCommand} --edition=2024 \
            --crate-name aos_boot_media \
            --crate-type rlib \
            ${mediaSource}/src/lib.rs \
            -o libaos_boot_media.rlib
          ${rustcCommand} --edition=2024 --test ${mediaSource}/src/lib.rs \
            -o aos-boot-media-tests
          ./aos-boot-media-tests
          ${rustcCommand} --edition=2024 \
            --crate-name aos_recovery \
            --crate-type rlib \
            ${recoverySource}/src/lib.rs \
            --extern aos_boot_identity=libaos_boot_identity.rlib \
            --extern aos_boot_media=libaos_boot_media.rlib \
            -o libaos_recovery.rlib
          # The binary names aos_recovery directly; rustc resolves that
          # library's own aos_boot_media dependency from this directory.
          ${rustcCommand} --edition=2024 \
            ${recoverySource}/src/main.rs \
            -L dependency=. \
            --extern aos_boot_identity=libaos_boot_identity.rlib \
            --extern aos_recovery=libaos_recovery.rlib \
            -o aos-recovery
          ${rustcCommand} --edition=2024 --test ${recoverySource}/src/lib.rs \
            --extern aos_boot_identity=libaos_boot_identity.rlib \
            --extern aos_boot_media=libaos_boot_media.rlib \
            -o aos-recovery-tests
          ./aos-recovery-tests
          AOS_RECOVERY_TEST_JQ=${buildJq}/bin/jq ./aos-recovery-tests \
            restore::tests::native_manifest_filter_accepts_current_producer_and_rejects_legacy_or_malformed_abi \
            --ignored --exact
        '';
      }
      {
        name = "install";
        script = ''
          mkdir -p $out/bin
          cp aos-recovery $out/bin/
        '';
      }
    ];

    meta = {
      description = "Run the bounded AOS signed-recovery console";
      license = "Apache-2.0";
    };
  }
