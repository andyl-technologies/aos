# Realized reference-graph delta builder.
# Invoked as the `build` phase of `lib/build/reference-graph.nix`.
#
# Expected environment:
#   out                           — derivation output directory
#   NIX_ATTRS_JSON_FILE           — structured attrs JSON containing `.roots` and `.subtract`
#   REQUESTED_ROOTS_JSON          — JSON array of requested canonical root store paths
#   REQUESTED_SUBTRACT_ROOTS_JSON — JSON array of canonical store paths to subtract

set -eu
export LC_ALL=C
mkdir -p "$out"

jq -e '
  (.roots | map(.path) | length) == (.roots | map(.path) | unique | length)
  and
  (.subtract | map(.path) | length) == (.subtract | map(.path) | unique | length)
' "$NIX_ATTRS_JSON_FILE" >/dev/null

# The exported graph can include build inputs that are not reachable
# from the requested output roots. Follow exact runtime references
# before writing registration records or a filesystem inventory.
jq \
  --argjson requestedRoots "$REQUESTED_ROOTS_JSON" \
  --argjson requestedSubtractRoots "$REQUESTED_SUBTRACT_ROOTS_JSON" '
  def reachable($by_path; $pending; $seen):
    if ($pending | length) == 0 then
      $seen
    else
      ($pending[-1]) as $path
      | if $seen[$path] then
          reachable($by_path; $pending[:-1]; $seen)
        else
          ($by_path[$path] // error("reference graph is missing " + $path)) as $entry
          | reachable(
              $by_path;
              ($pending[:-1] + $entry.references);
              ($seen + {($path): true})
            )
        end
    end;

  (.roots | INDEX(.path)) as $root_index
  | (.subtract | INDEX(.path)) as $subtract_index
  | reachable($root_index; $requestedRoots; {}) as $selected
  | reachable($subtract_index; $requestedSubtractRoots; {}) as $subtracted
  | [.roots[] | select($selected[.path] and ($subtracted[.path] | not))]
' "$NIX_ATTRS_JSON_FILE" > selected-order.json

selected_count=$(jq 'length' selected-order.json)
if [ "$selected_count" -eq 0 ]; then
  : > "$out/registration"
  : > "$out/store-paths"
else
  jq -r '
    map([.path, .narHash, .narSize, "", (.references | length)] + .references)
    | add
    | map("\(.)\n")
    | add
  ' selected-order.json | head -n -1 > "$out/registration"
  jq -r '.[].path' selected-order.json | sort > "$out/store-paths"
fi

jq -S \
  --arg schema "aos.reference-graph/v1" \
  --argjson roots "$REQUESTED_ROOTS_JSON" \
  --argjson subtractRoots "$REQUESTED_SUBTRACT_ROOTS_JSON" '
    {
      schema: $schema,
      roots: $roots,
      subtractRoots: $subtractRoots,
      paths: [
        .[] | {
          path: .path,
          narHash: .narHash,
          narSize: .narSize,
          references: (.references | sort)
        }
      ] | sort_by(.path)
    }
  ' selected-order.json > inventory.pretty.json
jq -cS . inventory.pretty.json > inventory.with-newline.json
inventory_size=$(stat -c %s inventory.with-newline.json)
truncate -s "$((inventory_size - 1))" inventory.with-newline.json
mv inventory.with-newline.json "$out/inventory.json"

rm -f selected-order.json inventory.pretty.json
