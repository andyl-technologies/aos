# Build an actual alternate source revision with the ordinary Worker recipe.
# The changed comment affects source identity without changing the wire ABI.
{
  lib,
  pkgs,
  worker,
  selected ? null,
}: let
  variantSource = pkgs.runCommand "hub-fleet-alternate-worker-source" {} ''
    cp -R ${worker.src}/. "$out"
    chmod u+w "$out/crates/hub/aos-hub-worker/src/lib.rs"
    printf '\n%s\n' '// This source snapshot belongs to the fleet revision-refusal fixture.' \
      >> "$out/crates/hub/aos-hub-worker/src/lib.rs"
  '';
  defaultDistribution =
    if worker ? passthru && worker.passthru ? withWorkerSource
    then worker.passthru.withWorkerSource variantSource
    else
      worker.override {
        workerSourceOverride = variantSource;
      };
  selection =
    if selected == null
    then {
      source = variantSource;
      distribution = defaultDistribution;
      purpose = "comment-only-source-revision";
    }
    else selected;
in
  assert builtins.attrNames selection == ["distribution" "purpose" "source"];
  assert builtins.elem selection.purpose ["comment-only-source-revision" "retained-source-revision"];
  assert toString selection.source != toString worker.src;
  assert toString selection.distribution != toString worker; {
    inherit (selection) source distribution purpose;
    sourceDigest = builtins.hashString "sha256" (toString selection.source);
    scriptVersion = "emulated-${builtins.hashString "sha256" (toString selection.source)}";
    features = ["do-e2e"];
    scope = "alternate revision for a refusal only; never current qualification";
  }
