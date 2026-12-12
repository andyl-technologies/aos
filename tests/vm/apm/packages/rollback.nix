# Packages VM checks for rollback workflows.
{
  testing,
  pkgs,
  fixtures,
  rollbackToolV1,
  rollbackToolV2,
  rollbackToolV3,
  realRollbackDeps,
  setupNixEnv,
}: {
  # -------------------------------------------------------------------------
  # 11. rollback-package — Roll back to previous generation
  # -------------------------------------------------------------------------
  rollback-package = testing.mkVMTest {
    name = "apm-rollback-package";
    rootfsDeps = realRollbackDeps;
    memory = 1024;
    testScript =
      ''
        ${fixtures.setupPreamble}
        ${setupNixEnv}
        ROLLBACK_V1_STORE="${rollbackToolV1}"
        ROLLBACK_V2_STORE="${rollbackToolV2}"
        ROLLBACK_V3_STORE="${rollbackToolV3}"
        JQ="${pkgs.jq}/bin/jq"
        IP="${pkgs.iproute2}/sbin/ip"
      ''
      + builtins.readFile ./_rollback/_helpers.bash
      + "\n"
      + builtins.readFile ./_rollback/_publish-and-upgrade.bash
      + "\n"
      + builtins.readFile ./_rollback/_rollback-and-gc.bash;
  };
}
