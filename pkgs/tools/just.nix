##! just — A handy way to save and run project-specific commands
{
  lib,
  mkCargoPackage,
  mkGithubUpstream,
  fetchCargoDeps,
}: let
  upstream = mkGithubUpstream {
    unitId = "just-1";
    family = "just";
    stream = "1";
    owner = "pkgs/tools/just.nix";
    version = "1.58.0";
    upstreamId = "1.58.0";
    repository = "casey/just";
    provider = "github-releases";
    major = 1;
    source = {
      authority = "github.com";
      path = [
        "casey"
        "just"
        "archive"
        "refs"
        "tags"
        {
          parts = [
            {
              componentField = {
                component = "main";
                field = "comparisonVersion";
              };
            }
            {literal = ".tar.gz";}
          ];
        }
      ];
      hash = "sha256-yKNubpOX8v38sMwkb823kLUqeE88jKvA2LrrAxhSoUg=";
    };
    artifacts.cargoDeps = {
      inputs = [
        {
          kind = "source";
          component = "main";
          slot = "source";
        }
      ];
      hash = "sha256-5s1zMl2GmPhRM5Pi3HXr1c3sE8WmUC/iderBeBkyBPo=";
      materializer = {
        kind = "cargo-deps";
        sourceRoot = ".";
        patches = [];
        builder = "fetchCargoDeps/v1";
      };
    };
  };
  inherit (upstream) version;
  src = upstream.components.main.sources.source;
  cargoDeps = fetchCargoDeps {
    inherit src;
    hash = upstream.artifacts.cargoDeps.hash;
  };
in
  mkCargoPackage {
    platformSupport = lib.packagePlatform.presets.linuxAndDarwinToolchain;
    pname = "just";
    smokeTest = lib.qualification.singleCommandProbe {
      primary = {
        input = "A justfile defining the variable answer as 42.";
        operation = "Evaluate the named variable through just's recipe parser.";
        expected = "just emits the exact variable value 42.";
        argv = ["@out@/bin/just" "--evaluate" "answer"];
        files = {
          justfile = "answer := \"42\"\n";
        };
        stdout = "42";
        stderr = "";
      };
      badInput = {
        input = "A justfile assignment with no value expression.";
        operation = "Parse and evaluate the malformed justfile.";
        expected = "just rejects the file with its parse-error status.";
        argv = ["@out@/bin/just" "--evaluate" "answer"];
        files = {
          justfile = "answer :=\n";
        };
      };
    };

    inherit version src;

    inherit cargoDeps;
    update = upstream.updateWithArtifacts {inherit cargoDeps;};

    doCheck = false;

    meta = {
      description = "just — a handy way to save and run project-specific commands";
      homepage = "https://github.com/casey/just";
      license = "CC0-1.0";
      mainProgram = "just";
    };
  }
