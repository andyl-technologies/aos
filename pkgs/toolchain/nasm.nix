##! nasm — Netwide Assembler (x86/x86-64)
{
  lib,
  mkAutotoolsPackage,
  fetchurl,
}: let
  version = "3.02";
in
  mkAutotoolsPackage {
    platformSupport = lib.packagePlatform.presets.linuxAndDarwinToolchain;
    pname = "nasm";
    smokeTest = lib.qualification.singleCommandProbe {
      primary = {
        input = "A flat-binary assembly source declaring the bytes answer=42.";
        operation = "Assemble the source into a raw binary.";
        expected = "NASM emits the exact declared byte sequence.";
        argv = ["@out@/bin/nasm" "-f" "bin" "answer.asm" "-o" "answer.bin"];
        files = {
          "answer.asm" = "bits 64\ndb \"answer=42\", 10\n";
        };
        artifacts = [
          {
            path = "answer.bin";
            text = "answer=42\n";
          }
        ];
        stdout = "";
        stderr = "";
      };
      badInput = {
        input = "An assembly source with an operand but no instruction mnemonic.";
        operation = "Assemble the malformed source as a flat binary.";
        expected = "NASM rejects the source with its assembly-error status.";
        argv = ["@out@/bin/nasm" "-f" "bin" "invalid.asm" "-o" "invalid.bin"];
        files = {
          "invalid.asm" = "bits 64\nrax, rbx\n";
        };
      };
    };

    inherit version;

    src = fetchurl {
      urls = [
        "https://www.nasm.us/pub/nasm/releasebuilds/${version}/nasm-${version}.tar.xz"
      ];
      hash = "sha256-hzNuulO0rP6RdCSrXVANKwBU2fUUjTXCJzzPLPtxLw0=";
    };

    runtimeDeps = [];
    propagatedDeps = [];

    dontDisableStatic = true;
    buildFlags = ["nasm" "ndisasm"];

    meta = {
      description = "nasm — Netwide Assembler for x86/x86-64";
      homepage = "https://www.nasm.us/";
      license = "BSD-2-Clause";
    };
  }
