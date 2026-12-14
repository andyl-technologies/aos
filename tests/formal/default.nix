##! Checks the Lean models under `formal/`.
##!
##! Building a model checks every proof, fails on any warning (an unfinished
##! proof is one), and runs the model's axiom audit. Each model's executable
##! then replays its conformance vectors, which the implementation of each
##! part must reproduce. See `docs/engineering/sandbox/formal-model.md`,
##! `docs/engineering/hub/formal-model.md`, `docs/engineering/crucible/formal-model.md`,
##! and `formal/terrane/Terrane.lean`.
{
  pkgs,
  crucibleConformance ? null,
}: let
  # Lake's build directory is local state, never model source.
  modelSource = name:
    builtins.path {
      path = ../../formal + "/${name}";
      name = "aos-formal-${name}-source";
      filter = path: _type: baseNameOf path != ".lake";
    };

  # Builds one model and runs its axiom audit. `library` is its Lean namespace
  # and source directory; `replayMode` selects how `_tla-check.sh` replays its
  # vectors and reads its program table.
  mkModelCheck = {
    name,
    library,
    replayMode,
    executable,
  }:
    pkgs.mkDerivation {
      pname = "aos-formal-${name}-check";
      version = "0";
      src = null;
      buildDeps = [pkgs.lean4 pkgs.jq];
      phases = [
        {
          name = "check";
          script =
            ''
              model_source="${modelSource name}"
              model_name="${name}"
              library="${library}"
              replay_mode="${replayMode}"
              executable="${executable}"
            ''
            + builtins.readFile ./_tla-check.sh;
        }
      ];
    };
in
  {
    sandbox = mkModelCheck {
      name = "sandbox";
      library = "Sandbox";
      # One directory per command holds an input and an expected file per case.
      replayMode = "directory";
      executable = "sandbox-model";
    };

    hub = mkModelCheck {
      name = "hub";
      library = "Hub";
      # One file per command holds its cases. The executable replays them all
      # and fails on a differing answer, a file with no command, or a command
      # with no file.
      replayMode = "hub";
      executable = "hub-model";
    };

    terrane = mkModelCheck {
      name = "terrane";
      library = "Terrane";
      # One directory per command holds an input and an expected file per case.
      replayMode = "directory";
      executable = "terrane-model";
    };

    crucible = mkModelCheck {
      name = "crucible";
      library = "Crucible";
      # One file per command holds its cases. The executable replays them all
      # in a single process and fails on a differing answer, a file with no
      # command, or a command with no file.
      replayMode = "hub";
      executable = "crucible-model";
    };
  }
  // (
    if crucibleConformance != null
    then {crucible-conformance = crucibleConformance;}
    else {}
  )
