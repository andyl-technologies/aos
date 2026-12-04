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
  sed,
  bash,
  coreutils,
}: let
  version = "4.11.0";
in
  mkDerivation {
    platformSupport = lib.packagePlatform.presets.linuxAndDarwinPublic;
    pname = "findutils";
    smokeTest = lib.qualification.singleCommandProbe {
      primary = {
        input = "A directory containing one matching and one nonmatching file.";
        operation = "Select regular files with the .txt suffix and print only their base name.";
        expected = "Find emits only the matching file name.";
        argv = [
          "@out@/bin/find"
          "@work@/primary/tree"
          "-type"
          "f"
          "-name"
          "*.txt"
          "-printf"
          "%f\\n"
        ];
        files = {
          "tree/answer.txt" = "42\n";
          "tree/ignored.log" = "no\n";
        };
        stdout = "answer.txt\n";
        stderr = "";
      };
      badInput = {
        input = "A directory path that does not exist.";
        operation = "Traverse the missing path.";
        expected = "Find rejects the missing traversal root with status 1.";
        argv = ["@out@/bin/find" "@work@/bad-input/missing"];
        stdout = "";
      };
    };

    # GNU has introduced incompatible CLI changes within the 4.x series.
    # https://lists.gnu.org/archive/html/info-gnu/2015-12/msg00014.html
    version = "=${version}";

    src = fetchurl {
      urls = ["https://mirrors.kernel.org/gnu/findutils/findutils-${version}.tar.xz"];
      hash = "sha256-v9GcsGzHHzNS1WfpAoTYzawCrIl3S76t8LUzsMEUMv0=";
    };

    buildDeps = [m4 flex bison autoconf automake texinfo gnumake sed];
    runtimeDeps = [bash coreutils];
    configureFlags = "--disable-nls";
    postInstall = ''
      if [ -f "$out/bin/updatedb" ]; then
        sed -i \
          -e "1s|^#!.*|#!${bash}/bin/bash|" \
          -e 's|sort="[^"]*/bin/sort\([^"]*\)"|sort="${coreutils}/bin/sort\1"|g' \
          "$out/bin/updatedb"
      fi
    '';

    meta = {
      description = "GNU find, xargs, and locate utilities";
      homepage = "https://www.gnu.org/software/findutils/";
      license = "GPL-3.0-or-later";
      platforms = ["x86_64-linux" "aarch64-linux" "x86_64-darwin" "aarch64-darwin"];
    };
  }
