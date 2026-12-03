##! crucible-guest — static guest white-box emitter
{
  lib,
  stdenv,
  mkAosBazelFirstPartyPackage,
  patchelf,
  buildPackages,
}: let
  version = "0.1.0";
  buildPatchelf =
    if stdenv.isCross
    then buildPackages.patchelf
    else patchelf;
in
  mkAosBazelFirstPartyPackage {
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
          cpu = ["x86_64" "aarch64"];
          os = ["linux"];
        }
      ];
      target = [];
      role = "public-package";
    };
    pname = "crucible-guest";
    inherit version;
    packageLabel = "//crates/crucible/crucible-guest:package";
    packageName = "crucible-guest";
    smokeTest = lib.qualification.commandProbe {
      "primary" = {
        "artifacts" = [];
        "expected" = "The command returns success and documents verbs:.";
        "files" = {};
        "input" = "The packaged crucible-guest command-line interface.";
        "operation" = "Request its offline help text.";
        "steps" = [
          {
            "argv" = [
              "@python@"
              "-c"
              "import subprocess\nresult = subprocess.run([\"@out@/bin/crucible-guest\",\"--help\"], capture_output=True, text=True)\nassert result.returncode == 0 and \"verbs:\" in (result.stdout + result.stderr), (result.returncode, result.stdout, result.stderr)\nprint(\"crucible-guest operation passed\")\n"
            ];
            "exit_code" = 0;
            "stderr" = {
              "exact" = "";
            };
            "stdout" = {
              "exact" = "crucible-guest operation passed\n";
            };
          }
        ];
      };
      "badInput" = {
        "artifacts" = [];
        "expected" = "The command rejects the unsupported option before performing its main operation.";
        "files" = {};
        "input" = "A crucible-guest invocation containing an unsupported command-line option.";
        "operation" = "Parse the unknown option without starting a service or contacting a remote endpoint.";
        "steps" = [
          {
            "argv" = [
              "@python@"
              "-c"
              "import subprocess, sys\nresult = subprocess.run([\"@out@/bin/crucible-guest\",\"aos-invalid-verb\"], capture_output=True, text=True)\nassert result.returncode != 0, (result.returncode, result.stdout, result.stderr)\nsys.stderr.write(\"crucible-guest rejected invalid input\\n\")\nraise SystemExit(7)\n"
            ];
            "exit_code" = 7;
            "observes_rejection" = true;
            "stderr" = {
              "exact" = "crucible-guest rejected invalid input\n";
            };
            "stdout" = {
              "exact" = "";
            };
          }
        ];
      };
    };

    buildDeps = [buildPatchelf];
    runtimeDeps = [];

    postInstall = ''
      test -x "$out/bin/crucible-guest"
      if patchelf --print-interpreter "$out/bin/crucible-guest" > "$TMPDIR/crucible-guest.interpreter" 2>/dev/null; then
        printf 'crucible-guest unexpectedly has ELF interpreter: '
        cat "$TMPDIR/crucible-guest.interpreter"
        exit 1
      fi

      doorbell_instruction_abi_version=$(sed -n \
        's/^pub const WHITEBOX_DOORBELL_INSTRUCTION_ABI_VERSION: u16 = \([0-9][0-9]*\);$/\1/p' \
        ${../../crates/crucible/crucible-qemu-protocol/src/doorbell_abi.rs})
      test -n "$doorbell_instruction_abi_version"

      mkdir -p "$out/nix-support"
      cat > "$out/nix-support/crucible-guest-build-info" <<INFO
      package=crucible-guest
      build_system=mkAosBazelFirstPartyPackage
      bazel_package=//crates/crucible/crucible-guest:package
      cargo_deps=fetchCargoVendor
      cargo_package=crucible-guest
      cargo_binary=crucible-guest
      rustflags=-C target-feature=+crt-static
      packaged_guest_system=${stdenv.hostPlatform.system}
      doorbell_instruction_abi_version=$doorbell_instruction_abi_version
      instruction_abi_architectures=x86_64,aarch64
      abi_source=crucible-protocol::doorbell_abi::WHITEBOX_DOORBELL_ABIS
      frame_source=crucible-protocol::doorbell_frame
      marker_source=crucible-protocol::doorbell_marker
      INFO
    '';

    meta = {
      description = "Static Crucible guest marker and typed-selectable client";
      homepage = "https://github.com/andyl/andyl-os";
      license = "Apache-2.0";
      mainProgram = "crucible-guest";
    };
  }
