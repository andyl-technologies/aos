##! ripgrep — Recursive regular-expression search
{
  lib,
  mkCargoPackage,
  fetchCargoDeps,
  fetchurl,
  pkg-config,
  pcre2,
}: let
  version = "15.2.0";
  src = fetchurl {
    urls = ["https://github.com/BurntSushi/ripgrep/archive/refs/tags/${version}.tar.gz"];
    hash = "sha256-dgUknT6w1fFw40FEmOM0Tiax56FHrsUYtXCQuAA2pWI=";
  };
  cargoDeps = fetchCargoDeps {
    inherit src;
    hash = "sha256-Dn+cJ9eqr5HfMsMqtSyOF1PwBVabKrDqTBNu4NA6HO0=";
  };
in
  mkCargoPackage {
    platformSupport = lib.packagePlatform.presets.linuxPublic;
    pname = "ripgrep";
    smokeTest = lib.qualification.singleCommandProbe {
      primary = {
        input = "Two lines containing one anchored answer assignment.";
        operation = "Search the file with an anchored regular expression and line numbers.";
        expected = "Ripgrep emits only the matching line and its line number.";
        argv = ["@out@/bin/rg" "--line-number" "^answer=42$" "values.txt"];
        files = {
          "values.txt" = "answer=41\nanswer=42\n";
        };
        stdout = "2:answer=42\n";
        stderr = "";
      };
      badInput = {
        input = "A text file containing no requested answer.";
        operation = "Search for an absent anchored value.";
        expected = "Ripgrep reports no match with status 1 and no output.";
        argv = ["@out@/bin/rg" "^answer=42$" "values.txt"];
        files = {
          "values.txt" = "answer=41\n";
        };
        stdout = "";
        stderr = "";
      };
    };

    # Keep module compatibility at this release until a broader policy is reviewed.
    version = "=${version}";
    inherit src cargoDeps;

    buildDeps = [pkg-config];
    runtimeDeps = [pcre2];
    buildFeatures = ["pcre2"];
    doCheck = false;

    checks = {
      testing,
      self,
      ...
    }: {
      tool = testing.mkToolCheck {
        pname = "tool-ripgrep";
        tool = self;
        command = "printf 'alpha\\nbeta\\n' | rg --pcre2 '^beta$' >/dev/null";
      };
    };

    meta = {
      description = "Fast recursive regular-expression search tool";
      homepage = "https://github.com/BurntSushi/ripgrep";
      license = "Unlicense OR MIT";
      mainProgram = "rg";
    };
  }
