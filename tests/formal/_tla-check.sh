# Formal model build, axiom audit, vector replay, and program-table check.
# Embedded via builtins.readFile from tests/formal/default.nix after
# model_source, model_name, library, replay_mode, and executable are assigned.

cp -R "$model_source" project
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
grep -E "^info: .*audited [0-9]+ $library declarations$" build.log

mkdir -p "$out"
case "$replay_mode" in
  directory)
    for input in vectors/*/*.input.json; do
      command=$(basename "$(dirname "$input")")
      case_name=$(basename "$input" .input.json)
      expected="vectors/$command/$case_name.expected.json"

      if ! ".lake/build/bin/$executable" "$command" "$input" > raw.json; then
        echo "$model_name model failed on vector $command/$case_name" >&2
        cat raw.json >&2
        exit 1
      fi
      jq -S . raw.json > actual.json
      jq -S . "$expected" > expected.json
      if ! cmp -s actual.json expected.json; then
        echo "$model_name model vector $command/$case_name differs from its expected output" >&2
        diff -u expected.json actual.json >&2 || true
        exit 1
      fi
      echo "$command/$case_name" >> "$out/vectors"
    done

    # An expected file with no input would never be replayed.
    for expected in vectors/*/*.expected.json; do
      if [ ! -f "${expected%.expected.json}.input.json" ]; then
        echo "$model_name model vector $expected has no input" >&2
        exit 1
      fi
    done

    table=vectors/programs/table.expected.json
    jq -r '.modules[]' "$table" | sort > table-modules
    jq -r '.commands[]' "$table" | sort > table-commands
    ls vectors | sort > tree-commands
    ;;
  hub)
    if ! ".lake/build/bin/$executable" replay vectors > "$out/vectors"; then
      cat "$out/vectors" >&2
      exit 1
    fi
    cat "$out/vectors"

    table=vectors/programs.json
    jq -r '.[0].expected.modules[]' "$table" | sort > table-modules
    jq -r '.[0].expected.commands[]' "$table" | sort > table-commands
    for f in vectors/*.json; do basename "$f" .json; done | sort > tree-commands
    ;;
  *)
    echo "unknown replay mode: $replay_mode" >&2
    exit 1
    ;;
esac

# The program table names modules and commands as text, so nothing
# in Lean ties it to the tree. A module or vector command missing
# from the table would be a part no program is told to implement.
find "$library" -name '*.lean' | sed -e 's#/#.#g' -e 's#\.lean$##' | sort > tree-modules
if ! cmp -s table-modules tree-modules; then
  echo "$library.Programs does not list exactly the model's modules" >&2
  diff -u table-modules tree-modules >&2 || true
  exit 1
fi

if ! cmp -s table-commands tree-commands; then
  echo "$library.Programs does not list exactly the vector commands" >&2
  diff -u table-commands tree-commands >&2 || true
  exit 1
fi

grep -E "audited [0-9]+ $library declarations" build.log > "$out/audit"
