##! lzip — Lossless LZMA-based data compressor
{
  lib,
  mkAutotoolsPackage,
  fetchurl,
}: let
  version = "1.26";
in
  mkAutotoolsPackage {
    platformSupport = lib.packagePlatform.presets.linuxAndDarwinPublic;
    pname = "lzip";
    smokeTest = lib.qualification.commandProbe {
      "primary" = {
        "artifacts" = [];
        "expected" = "The decompressed bytes exactly equal the original text.";
        "files" = {
          "answer.txt" = "answer=42\n";
        };
        "input" = "A fixed text file compressed into an lzip member.";
        "operation" = "Compress the file and decode the member back to standard output.";
        "steps" = [
          {
            "argv" = [
              "@out@/bin/lzip"
              "-k"
              "answer.txt"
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
              "@out@/bin/lzip"
              "-d"
              "-c"
              "answer.txt.lz"
            ];
            "exit_code" = 0;
            "stderr" = {
              "exact" = "";
            };
            "stdout" = {
              "exact" = "answer=42\n";
            };
          }
        ];
      };
      "badInput" = {
        "artifacts" = [];
        "expected" = "lzip reports corrupt input with its data-error status.";
        "files" = {
          "invalid.lz" = "not an lzip member\n";
        };
        "input" = "A byte sequence that is not an lzip member.";
        "operation" = "Attempt to decompress the malformed member.";
        "steps" = [
          {
            "argv" = [
              "@out@/bin/lzip"
              "-d"
              "-c"
              "invalid.lz"
            ];
            "exit_code" = 2;
            "observes_rejection" = true;
          }
        ];
      };
    };

    inherit version;

    src = fetchurl {
      urls = [
        "https://download.savannah.gnu.org/releases/lzip/lzip-${version}.tar.gz"
      ];
      hash = "sha256-ZBzzCWFSXL47NAzIg0NsiFTp9QMvRZ9ETeR4K2IeZXI=";
    };

    runtimeDeps = [];
    propagatedDeps = [];

    dontDisableStatic = true;
    configureFlags = [
      "CPPFLAGS=-DNDEBUG"
      "CXXFLAGS=-O3"
    ];
    doCheck = true;

    checks = {
      testing,
      self,
      ...
    }: {
      tool = testing.mkToolCheck {
        pname = "tool-lzip";
        tool = self;
        command = ''printf "lzip round trip\n" | lzip -c | lzip -dc | grep -q "lzip round trip"'';
      };
    };

    meta = {
      description = "Lossless data compressor based on the LZMA algorithm";
      homepage = "https://www.nongnu.org/lzip/lzip.html";
      license = "GPL-2.0-or-later";
      mainProgram = "lzip";
    };
  }
