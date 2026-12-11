# Personal packages use signed imports through the shared, root-owned Nix store.
{
  testing,
  pkgs,
  fixtures,
  installBasicTool,
  installDepTool,
  installWithDepsTool,
  realInstallDeps,
  setupNixEnv,
}: {
  user-store-trust = testing.mkVMTest {
    name = "apm-user-store-trust";
    memory = 1536;
    rootfsDeps = realInstallDeps ++ [pkgs.util-linux pkgs.diffutils pkgs.sed];

    testScript =
      ''
        set -euo pipefail
        ${fixtures.setupPreamble}
        ${setupNixEnv}
        BASIC_STORE="${installBasicTool}"
        DEP_STORE="${installDepTool}"
        WRAPPER_STORE="${installWithDepsTool}"
        BASH_STORE="${pkgs.bash}"
        BASH_BIN="${pkgs.bash}/bin/bash"
        SETPRIV="${pkgs.util-linux}/bin/setpriv"
        ENV_BIN="${pkgs.coreutils}/bin/env"
        ID_BIN="${pkgs.coreutils}/bin/id"
        IP="${pkgs.iproute2}/sbin/ip"
      ''
      + builtins.readFile ./_user-store.bash;
  };
}
