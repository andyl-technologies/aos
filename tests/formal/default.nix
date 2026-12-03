##! Checks the Lean models under `formal/`.
##!
##! Building a model checks every proof, fails on any warning (an unfinished
##! proof is one), and runs the model's axiom audit. The terrane model's
##! executable then replays its conformance vectors, which the runtime's
##! implementation of each part must reproduce. See
##! `docs/engineering/terrane/formal-model.md`.
{pkgs}: let
  # Lake's build directory is local state, never model source.
  terraneSource = builtins.path {
    path = ../../formal/terrane;
    name = "aos-formal-terrane-source";
    filter = path: _type: baseNameOf path != ".lake";
  };
in {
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

          grep -E 'audited [0-9]+ Terrane declarations' build.log > "$out/audit"
        '';
      }
    ];
  };
}
