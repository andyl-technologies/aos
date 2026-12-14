##! Read-only native production evaluation, schema validation, and determinism.
{
  pkgs,
  lib,
  mkSystem,
  fixture ? import ../../tests/effects/deployment-fixture.nix {inherit pkgs lib;},
  inputs ?
    import ../build/closure-info.nix {inherit pkgs lib;} {
      pname = "native-config-evaluation-inputs";
      rootPaths = [fixture];
    },
  driver ? pkgs.aos-package-evaluation-driver,
}: let
  policyChecks = import ../../tests/effects/configuration-policy.nix;
in
  assert builtins.all (value: value == true) (builtins.attrValues policyChecks);
    pkgs.mkDerivation {
      pname = "config-eval-check";
      version = "0";
      src = null;
      buildDeps = [driver pkgs.coreutils pkgs.diffutils pkgs.jq pkgs.nix inputs];
      phases = [
        {
          name = "check";
          script =
            ''
              INPUTS=${lib.escapeShellArg "${inputs}"}
              NIX_BIN=${lib.escapeShellArg "${pkgs.nix}/bin"}
              COREUTILS_BIN=${lib.escapeShellArg "${pkgs.coreutils}/bin"}
              DRIVER_BIN=${lib.escapeShellArg "${driver}/bin"}
              FIXTURE=${lib.escapeShellArg "${fixture}"}
              DIFFUTILS_BIN=${lib.escapeShellArg "${pkgs.diffutils}/bin"}
              JQ_BIN=${lib.escapeShellArg "${pkgs.jq}/bin"}
            ''
            + builtins.readFile ./_config-eval-check.sh;
        }
      ];
    }
