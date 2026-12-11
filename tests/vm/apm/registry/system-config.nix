# Registry VM checks for system config workflows.
{
  testing,
  pkgs,
  fixtures,
  maintainerWorkflowDeps,
  setupNixPublishEnv,
  closureLeafTool,
  closureRootTool,
}: {
  # -------------------------------------------------------------------------
  # registry-system-config-dir-workflow — Redirected system config on non-AOS hosts
  # -------------------------------------------------------------------------
  registry-system-config-dir-workflow = testing.mkVMTest {
    name = "apm-registry-system-config-dir-workflow";
    rootfsDeps =
      maintainerWorkflowDeps
      ++ [
        pkgs.jq
        closureLeafTool
        closureRootTool
      ];
    memory = 2048;
    testScript =
      ''
        ${fixtures.setupPreamble}
        ${setupNixPublishEnv}
        ROOT_STORE="${closureRootTool}"
        LEAF_STORE="${closureLeafTool}"
        IP="${pkgs.iproute2}/sbin/ip"
        JQ="${pkgs.jq}/bin/jq"
      ''
      + builtins.readFile ./_system-config.bash;
  };
}
