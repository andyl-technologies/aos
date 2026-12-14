##! Checks policy closure and the Rust fixture against the authoritative Nix data.
{
  pkgs,
  lib,
  nativeAdapterMatrix,
  nativeOperationSpec,
}: let
  fixtures = import ./_policy-fixtures.nix {
    inherit pkgs lib nativeAdapterMatrix nativeOperationSpec;
  };
  assertionsPassed = import ./_policy-assertions.nix {
    inherit lib fixtures nativeAdapterMatrix nativeOperationSpec;
  };
in
  assert assertionsPassed;
    pkgs.writeTextFile {
      name = "aos-qualification-policy-check";
      destination = "/check-details-input.json";
      text = builtins.toJSON fixtures.abilityCheckDetailsInput;
      checkPhase = ''
        test -f ${fixtures.declarativeProbeCheck}/result.json
        ${pkgs.python3}/bin/python3 \
          ${./ability-check-details.py} \
          $out/check-details-input.json \
          ${../../lib/testing/qualification-ability.py}
      '';
    }
