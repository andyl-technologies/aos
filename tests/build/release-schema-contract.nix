##! Validates evaluated Nix release JSON outputs against compiled Rust deserializers.
##!
##! Consumes the pure evaluation artifacts produced by `tests/build/release-eval.nix`
##! and checks `QualificationContract`, `PackageInventoryV1`, four-platform
##! `DerivationInventoryV1`, `ArtifactProfile`, and `AssemblyRecipeV1`
##! (`assembly-recipe.json`) through the production strict deserializers so
##! Nix-to-Rust schema drift fails closed automatically.
{
  pkgs,
  releaseEval,
}:
pkgs.mkDerivation {
  pname = "aos-release-schema-contract-check";
  version = "0";
  src = null;
  preferLocalBuild = true;
  allowSubstitutes = false;
  buildDeps = [
    pkgs.aos.testSupport
    pkgs.jq
  ];

  phases = [
    {
      name = "check";
      script = ''
        set -eu

        mkdir -p "$TMPDIR/recipes"
        for platform in x86_64-linux aarch64-linux; do
          # Apply the exact jq canonicalization and command-line fill used by
          # _assemble-unsigned-image.sh when emitting assembly-recipe.json.
          jq -cS \
            --arg slotA "root=PARTLABEL=root-a roothash=0000000000000000000000000000000000000000000000000000000000000000 aos.verity-uuid=00000000-0000-4000-8000-000000000001" \
            --arg slotB "root=PARTLABEL=root-b roothash=0000000000000000000000000000000000000000000000000000000000000000 aos.verity-uuid=00000000-0000-4000-8000-000000000001" \
            '.command_lines.slot_a = $slotA | .command_lines.slot_b = $slotB' \
            "${releaseEval}/assembly-recipe-template-$platform.json" \
            > "$TMPDIR/recipes/assembly-recipe-$platform.json.tmp"
          recipe_size=$(stat -c %s "$TMPDIR/recipes/assembly-recipe-$platform.json.tmp")
          [ "$recipe_size" -gt 1 ]
          truncate -s $((recipe_size - 1)) "$TMPDIR/recipes/assembly-recipe-$platform.json.tmp"
          mv "$TMPDIR/recipes/assembly-recipe-$platform.json.tmp" \
            "$TMPDIR/recipes/assembly-recipe-$platform.json"
        done

        aos-release-fleet-fixture validate-release-contracts \
          --qualification "${releaseEval}/release-qualification.json" \
          --package-inventory "${releaseEval}/release-package-inventory.json" \
          --derivation-inventory "${releaseEval}/release-package-derivations-x86_64-linux.json" \
          --derivation-inventory "${releaseEval}/release-package-derivations-aarch64-linux.json" \
          --derivation-inventory "${releaseEval}/release-package-derivations-x86_64-darwin.json" \
          --derivation-inventory "${releaseEval}/release-package-derivations-aarch64-darwin.json" \
          --artifact-profile "${releaseEval}/aos-experimental-release-x86_64-linux.json" \
            "andyl/experimental" "https://aos.andyl.org" \
          --artifact-profile "${releaseEval}/aos-experimental-release-aarch64-linux.json" \
            "andyl/experimental" "https://aos.andyl.org" \
          --artifact-profile "${releaseEval}/aos-experimental-staging-release-x86_64-linux.json" \
            "andyl/experimental" "https://aos.staging.andyl.org" \
          --assembly-recipe "$TMPDIR/recipes/assembly-recipe-x86_64-linux.json" \
          --assembly-recipe "$TMPDIR/recipes/assembly-recipe-aarch64-linux.json"

        mkdir -p "$out"
        printf 'PASS\n' > "$out/result"
      '';
    }
  ];
}
