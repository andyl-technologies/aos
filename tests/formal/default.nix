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
  # and source directory; `replay` is the shell that then checks its vectors
  # and its program table, which each model lays out in its own way.
  mkModelCheck = {
    name,
    library,
    replay,
  }:
    pkgs.mkDerivation {
      pname = "aos-formal-${name}-check";
      version = "0";
      src = null;
      buildDeps = [pkgs.lean4 pkgs.jq];
      phases = [
        {
          name = "check";
          script = ''
            cp -R ${modelSource name} project
            chmod -R u+w project
            cd project

            # Lake keeps per-user state under HOME. The project has no
            # dependencies, so it never reaches the network.
            export HOME="$TMPDIR/home"
            mkdir -p "$HOME"

            # Link the executable with the toolchain's default compiler, as the
            # Lean package's own check does, rather than the builder's CC.
            # The builder shell has no pipefail, so keep Lake's exit status.
            if ! env -u CC -u AR -u LD_LIBRARY_PATH lake build > build.log 2>&1; then
              cat build.log >&2
              exit 1
            fi
            cat build.log
            grep -E '^info: .*audited [0-9]+ ${library} declarations$' build.log

            mkdir -p "$out"
            ${replay}

            # The program table names modules and commands as text, so nothing
            # in Lean ties it to the tree. A module or vector command missing
            # from the table would be a part no program is told to implement.
            find ${library} -name '*.lean' | sed -e 's#/#.#g' -e 's#\.lean$##' | sort > tree-modules
            if ! cmp -s table-modules tree-modules; then
              echo "${library}.Programs does not list exactly the model's modules" >&2
              diff -u table-modules tree-modules >&2 || true
              exit 1
            fi

            if ! cmp -s table-commands tree-commands; then
              echo "${library}.Programs does not list exactly the vector commands" >&2
              diff -u table-commands tree-commands >&2 || true
              exit 1
            fi

            grep -E 'audited [0-9]+ ${library} declarations' build.log > "$out/audit"
          '';
        }
      ];
    };

  # Replays directory-per-command vector trees used by sandbox and terrane.
  mkDirectoryReplay = {
    name,
    executable,
  }: ''
    for input in vectors/*/*.input.json; do
      command=$(basename "$(dirname "$input")")
      name=$(basename "$input" .input.json)
      expected="vectors/$command/$name.expected.json"

      if ! .lake/build/bin/${executable} "$command" "$input" > raw.json; then
        echo "${name} model failed on vector $command/$name" >&2
        cat raw.json >&2
        exit 1
      fi
      jq -S . raw.json > actual.json
      jq -S . "$expected" > expected.json
      if ! cmp -s actual.json expected.json; then
        echo "${name} model vector $command/$name differs from its expected output" >&2
        diff -u expected.json actual.json >&2 || true
        exit 1
      fi
      echo "$command/$name" >> "$out/vectors"
    done

    # An expected file with no input would never be replayed.
    for expected in vectors/*/*.expected.json; do
      if [ ! -f "''${expected%.expected.json}.input.json" ]; then
        echo "${name} model vector $expected has no input" >&2
        exit 1
      fi
    done

    table=vectors/programs/table.expected.json
    jq -r '.modules[]' "$table" | sort > table-modules
    jq -r '.commands[]' "$table" | sort > table-commands
    ls vectors | sort > tree-commands
  '';
in
  {
    sandbox = mkModelCheck {
      name = "sandbox";
      library = "Sandbox";

      # One directory per command holds an input and an expected file per case.
      replay = mkDirectoryReplay {
        name = "sandbox";
        executable = "sandbox-model";
      };
    };

    hub = mkModelCheck {
      name = "hub";
      library = "Hub";

      # One file per command holds its cases. The executable replays them all
      # and fails on a differing answer, a file with no command, or a command
      # with no file.
      replay = ''
        if ! .lake/build/bin/hub-model replay vectors > "$out/vectors"; then
          cat "$out/vectors" >&2
          exit 1
        fi
        cat "$out/vectors"

        table=vectors/programs.json
        jq -r '.[0].expected.modules[]' "$table" | sort > table-modules
        jq -r '.[0].expected.commands[]' "$table" | sort > table-commands
        for f in vectors/*.json; do basename "$f" .json; done | sort > tree-commands
      '';
    };

    terrane = mkModelCheck {
      name = "terrane";
      library = "Terrane";

      # One directory per command holds an input and an expected file per case.
      replay = mkDirectoryReplay {
        name = "terrane";
        executable = "terrane-model";
      };
    };

    crucible = mkModelCheck {
      name = "crucible";
      library = "Crucible";

      # One file per command holds its cases. The executable replays them all
      # in a single process and fails on a differing answer, a file with no
      # command, or a command with no file.
      replay = ''
        if ! .lake/build/bin/crucible-model replay vectors > "$out/vectors"; then
          cat "$out/vectors" >&2
          exit 1
        fi
        cat "$out/vectors"

        table=vectors/programs.json
        jq -r '.[0].expected.modules[]' "$table" | sort > table-modules
        jq -r '.[0].expected.commands[]' "$table" | sort > table-commands
        for f in vectors/*.json; do basename "$f" .json; done | sort > tree-commands
      '';
    };
  }
  // (
    if crucibleConformance != null
    then {crucible-conformance = crucibleConformance;}
    else {}
  )
