# Check script extracted from lib/testing/config-eval.nix.
# Embedded via builtins.readFile after store path exports.

set -eu
mkdir -p "$out"
evaluation_store_root="$TMPDIR/evaluation-store"
evaluation_store="local?root=$evaluation_store_root"
mkdir -p "$evaluation_store_root/nix/store"
while IFS= read -r store_path; do
  cp -a --no-preserve=ownership "$store_path" "$evaluation_store_root/nix/store/"
done < "$INPUTS/store-paths"
"$NIX_BIN/nix-store" --store "$evaluation_store" --init
"$NIX_BIN/nix-store" --store "$evaluation_store" --load-db < "$INPUTS/registration"
# The writable store root changes physical storage only; retained
# descriptors and their Nix paths keep the canonical logical store.
export AOS_NIX_STORE_DIR=/nix/store
export AOS_NIX_EVAL_STORE="$evaluation_store"
export AOS_NIX_STORE="$NIX_BIN/nix-store"
export AOS_NIX_INSTANTIATE="$NIX_BIN/nix-instantiate"

# An explicit Nix suite must suffice even when PATH cannot supply
# evaluator tools. This also exercises Nix's multicall entry points.
for evaluation in first second; do
  echo "Checking native read-only evaluation: $evaluation"
  if ! PATH=/no-evaluator-on-path "$COREUTILS_BIN/timeout" 60 \
    "$DRIVER_BIN/package_deployment_check" --evaluate-only \
    "$FIXTURE/fixture.json" "$NIX_BIN/nix-store" \
    > "$out/$evaluation.json" 2> "$out/$evaluation.stderr"; then
    cat "$out/$evaluation.stderr" >&2
    echo "Native read-only evaluation failed: $evaluation" >&2
    exit 1
  fi
done
"$DIFFUTILS_BIN/cmp" "$out/first.json" "$out/second.json"
# Replay retains the immutable descriptor, authenticated publication
# companions, and source roots without granting execution authority.
if ! "$JQ_BIN/jq" -e \
  --slurpfile fixture "$FIXTURE/fixture.json" \
  '([$fixture[0].library, $fixture[0].configuration]
    + $fixture[0].document.inputs
    + ($fixture[0].publications | map(.envelope | sub("/[^/]+$"; "")))
    | unique) as $expected
    | (del(.inputs) == ($fixture[0].document | del(.inputs)))
      and ((.inputs - $expected) as $descriptors
        | ($descriptors | length) == 1
          and ($descriptors[0] | endswith("-evaluation-input.json")))
      and (($expected - .inputs | length) == 0)' \
  "$out/first.json" >/dev/null; then
  echo "Native deployment differs from the admitted fixture" >&2
  "$JQ_BIN/jq" '{schema, scope, inputs}' "$out/first.json" >&2
  exit 1
fi
descriptor_path="$("$JQ_BIN/jq" -r \
  --slurpfile fixture "$FIXTURE/fixture.json" \
  '.inputs - ([$fixture[0].library, $fixture[0].configuration]
    + $fixture[0].document.inputs
    + ($fixture[0].publications | map(.envelope | sub("/[^/]+$"; "")))
    | unique) | .[0]' "$out/first.json")"
cp "$evaluation_store_root$descriptor_path" "$out/evaluation-input.json"
echo PASS > "$out/result"
