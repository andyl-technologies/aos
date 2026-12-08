##! Checks the Lean models under `formal/`.
##!
##! Building a model checks every proof, fails on any warning (an unfinished
##! proof is one), and runs the model's axiom audit. Each model's executable
##! then replays its conformance vectors, which the runtime's implementation of
##! each part must reproduce. See `docs/engineering/sandbox/formal-model.md`
##! and `formal/terrane/Terrane.lean`.
{pkgs}: let
  # Lake's build directory is local state, never model source.
  sandboxSource = builtins.path {
    path = ../../formal/sandbox;
    name = "aos-formal-sandbox-source";
    filter = path: _type: baseNameOf path != ".lake";
  };

  terraneSource = builtins.path {
    path = ../../formal/terrane;
    name = "aos-formal-terrane-source";
    filter = path: _type: baseNameOf path != ".lake";
  };
in {
  sandbox = pkgs.mkDerivation {
    pname = "aos-formal-sandbox-check";
    version = "0";
    src = null;
    buildDeps = [pkgs.lean4 pkgs.jq];
    phases = [
      {
        name = "check";
        script = ''
          cp -R ${sandboxSource} project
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
          grep -E '^info: .*audited [0-9]+ Sandbox declarations$' build.log

          mkdir -p "$out"
          # Each directory of vectors is named after the command that replays it.
          for input in vectors/*/*.input.json; do
            command=$(basename "$(dirname "$input")")
            name=$(basename "$input" .input.json)
            expected="vectors/$command/$name.expected.json"

            .lake/build/bin/sandbox-model "$command" "$input" | jq -S . > actual.json
            jq -S . "$expected" > expected.json
            if ! cmp -s actual.json expected.json; then
              echo "sandbox model vector $command/$name differs from its expected output" >&2
              diff -u expected.json actual.json >&2 || true
              exit 1
            fi
            echo "$command/$name" >> "$out/vectors"
          done

          # An expected file with no input would never be replayed.
          for expected in vectors/*/*.expected.json; do
            if [ ! -f "''${expected%.expected.json}.input.json" ]; then
              echo "sandbox model vector $expected has no input" >&2
              exit 1
            fi
          done

          # The program table names modules and commands as text, so nothing
          # in Lean ties it to the tree. A module or vector directory missing
          # from the table would be a part no program is told to implement.
          table=vectors/programs/table.expected.json
          jq -r '.modules[]' "$table" | sort > table-modules
          find Sandbox -name '*.lean' | sed -e 's#/#.#g' -e 's#\.lean$##' | sort > tree-modules
          if ! cmp -s table-modules tree-modules; then
            echo "Sandbox.Programs does not list exactly the model's modules" >&2
            diff -u table-modules tree-modules >&2 || true
            exit 1
          fi

          jq -r '.commands[]' "$table" | sort > table-commands
          ls vectors | sort > tree-commands
          if ! cmp -s table-commands tree-commands; then
            echo "Sandbox.Programs does not list exactly the vector commands" >&2
            diff -u table-commands tree-commands >&2 || true
            exit 1
          fi

          grep -E 'audited [0-9]+ Sandbox declarations' build.log > "$out/audit"
        '';
      }
    ];
  };

  terrane = pkgs.mkDerivation {
    pname = "aos-formal-terrane-check";
    version = "0";
    src = null;
    buildDeps = [pkgs.lean4 pkgs.jq];
    phases = [
      {
        name = "check";
        script = ''
          cp -R ${terraneSource} project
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
          grep -E '^info: .*audited [0-9]+ Terrane declarations$' build.log

          mkdir -p "$out"
          # Each directory of vectors is named after the command that replays it.
          for input in vectors/*/*.input.json; do
            command=$(basename "$(dirname "$input")")
            name=$(basename "$input" .input.json)
            expected="vectors/$command/$name.expected.json"

            .lake/build/bin/terrane-model "$command" "$input" | jq -S . > actual.json
            jq -S . "$expected" > expected.json
            if ! cmp -s actual.json expected.json; then
              echo "terrane model vector $command/$name differs from its expected output" >&2
              diff -u expected.json actual.json >&2 || true
              exit 1
            fi
            echo "$command/$name" >> "$out/vectors"
          done

          # An expected file with no input would never be replayed.
          for expected in vectors/*/*.expected.json; do
            if [ ! -f "''${expected%.expected.json}.input.json" ]; then
              echo "terrane model vector $expected has no input" >&2
              exit 1
            fi
          done

          # The program table names modules and commands as text, so nothing
          # in Lean ties it to the tree. A module or vector directory missing
          # from the table would be a part no program is told to implement.
          table=vectors/programs/table.expected.json
          jq -r '.modules[]' "$table" | sort > table-modules
          find Terrane -name '*.lean' | sed -e 's#/#.#g' -e 's#\.lean$##' | sort > tree-modules
          if ! cmp -s table-modules tree-modules; then
            echo "Terrane.Programs does not list exactly the model's modules" >&2
            diff -u table-modules tree-modules >&2 || true
            exit 1
          fi

          jq -r '.commands[]' "$table" | sort > table-commands
          ls vectors | sort > tree-commands
          if ! cmp -s table-commands tree-commands; then
            echo "Terrane.Programs does not list exactly the vector commands" >&2
            diff -u table-commands tree-commands >&2 || true
            exit 1
          fi

          grep -E 'audited [0-9]+ Terrane declarations' build.log > "$out/audit"
        '';
      }
    ];
  };
}
