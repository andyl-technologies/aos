##! Checks the retained native lower producer against its actual EROFS handler.
{
  pkgs,
  lib,
  mkSystem,
}: let
  fixture = import ../../tests/effects/_configuration-lower-fixture.nix {inherit lib pkgs;};
  invocation = pkgs.writeTextFile {
    name = "configuration-lower-invocation.json";
    text = builtins.toJSON fixture.invocation;
  };
  provider = pkgs.aos-configuration-lower;
in
  pkgs.mkDerivation {
    pname = "config-materialize-check";
    version = "0";
    src = null;
    buildDeps = [provider pkgs.coreutils pkgs.diffutils pkgs.grep pkgs.jq pkgs.erofs-utils];
    phases = [
      {
        name = "check";
        script =
          ''
            INVOCATION=${lib.escapeShellArg "${invocation}"}
            PROVIDER_BIN=${lib.escapeShellArg "${provider}/bin"}
            COREUTILS_BIN=${lib.escapeShellArg "${pkgs.coreutils}/bin"}
            DIFFUTILS_BIN=${lib.escapeShellArg "${pkgs.diffutils}/bin"}
            GREP_BIN=${lib.escapeShellArg "${pkgs.grep}/bin"}
            JQ_BIN=${lib.escapeShellArg "${pkgs.jq}/bin"}
            EROFS_BIN=${lib.escapeShellArg "${pkgs.erofs-utils}/bin"}
          ''
          + builtins.readFile ./_config-materialize-check.sh;
      }
    ];
  }
