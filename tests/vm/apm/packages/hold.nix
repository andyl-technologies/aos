# Packages VM checks for hold workflows.
{
  testing,
  pkgs,
  fixtures,
  holdToolV1,
  holdToolV2,
  realHoldDeps,
  setupNixEnv,
}: {
  # -------------------------------------------------------------------------
  # 16. hold-prevent-upgrade — Hold/unhold prevents/allows upgrades
  # -------------------------------------------------------------------------
  hold-prevent-upgrade = testing.mkVMTest {
    name = "apm-hold-prevent-upgrade";
    rootfsDeps = realHoldDeps;
    memory = 1024;
    testScript =
      ''
        ${fixtures.setupPreamble}
        ${setupNixEnv}
        HOLD_V1_STORE="${holdToolV1}"
        HOLD_V2_STORE="${holdToolV2}"
        JQ="${pkgs.jq}/bin/jq"
        IP="${pkgs.iproute2}/sbin/ip"
      ''
      + builtins.readFile ./_hold.bash;
  };
}
