{
  lib,
  mkDerivation,
  fetchurl,
  m4,
  flex,
  bison,
  autoconf,
  automake,
  texinfo,
  gnumake,
}: let
  version = "4.10";
in
  mkDerivation {
    platformSupport = lib.packagePlatform.presets.linuxAndDarwinPublic;
    pname = "sed";
    smokeTest = lib.qualification.singleCommandProbe {
      primary = {
        input = "A line containing the decimal value 41.";
        operation = "Replace the value with 42 using a basic regular expression.";
        expected = "Sed writes the transformed line exactly.";
        argv = ["@out@/bin/sed" "s/41/42/"];
        stdin = "answer=41\n";
        stdout = "answer=42\n";
        stderr = "";
      };
      badInput = {
        input = "A substitution expression with an unterminated regular expression.";
        operation = "Parse the malformed expression.";
        expected = "Sed rejects the expression with its script-error status.";
        argv = ["@out@/bin/sed" "s/[unterminated/42/"];
        stdout = "";
      };
    };

    inherit version;

    src = fetchurl {
      urls = ["https://mirrors.kernel.org/gnu/sed/sed-${version}.tar.xz"];
      hash = "sha256-uOchgrLslqNXTimYxHt6qmTMIM4ADY6awxPMB87PKMc=";
    };

    buildDeps = [m4 flex bison autoconf automake texinfo gnumake];
    runtimeDeps = [];
    configureFlags = "--disable-nls";

    meta = {
      description = "GNU stream editor";
      homepage = "https://www.gnu.org/software/sed/";
      license = "GPL-3.0-or-later";
      platforms = ["x86_64-linux" "aarch64-linux" "x86_64-darwin" "aarch64-darwin"];
    };
  }
