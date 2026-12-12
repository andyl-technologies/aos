# Packages VM checks for command surface workflows.
{
  testing,
  pkgs,
  fixtures,
  surfaceLeafTool,
  surfaceTool,
  surfaceUpgradeV1,
  surfaceUpgradeV2,
  sourcefulV1,
  sourcefulV2,
  sourcefulSourceV1,
  sourcefulSourceV2,
  sourceClosureRuntime,
  sourceClosureSourceDep,
  sourceClosureSourceRoot,
  realCommandSurfaceDeps,
  setupNixEnv,
}: {
  # -------------------------------------------------------------------------
  # 15. command-surface — Real APM command surface workflow
  # -------------------------------------------------------------------------
  command-surface = testing.mkVMTest {
    name = "apm-command-surface";
    rootfsDeps = realCommandSurfaceDeps;
    memory = 2048;
    testScript =
      ''
        ${fixtures.setupPreamble}
        ${setupNixEnv}

        echo "==> Test: real APM command surface workflow"

        SURFACE_STORE="${surfaceTool}"
        LEAF_STORE="${surfaceLeafTool}"
        UPGRADE_V1_STORE="${surfaceUpgradeV1}"
        UPGRADE_V2_STORE="${surfaceUpgradeV2}"
        SOURCE_V1_STORE="${sourcefulV1}"
        SOURCE_V2_STORE="${sourcefulV2}"
        SOURCE_V1_SRC_STORE="${sourcefulSourceV1}"
        SOURCE_V2_SRC_STORE="${sourcefulSourceV2}"
        SOURCE_CLOSURE_STORE="${sourceClosureRuntime}"
        SOURCE_CLOSURE_SRC_STORE="${sourceClosureSourceRoot}"
        SOURCE_CLOSURE_DEP_STORE="${sourceClosureSourceDep}"
        JQ="${pkgs.jq}/bin/jq"
        IP="${pkgs.iproute2}/sbin/ip"
      ''
      + builtins.readFile ./_command-surface/_setup-and-publish.bash
      + "\n"
      + builtins.readFile ./_command-surface/_install-and-query.bash
      + "\n"
      + builtins.readFile ./_command-surface/_upgrade-and-sourceful.bash
      + "\n"
      + builtins.readFile ./_command-surface/_disable-and-remove.bash;
  };
}
