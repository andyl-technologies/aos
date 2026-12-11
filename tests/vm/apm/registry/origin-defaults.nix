# Registry VM checks for origin defaults workflows.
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
  # registry-origin-defaults-workflow — APR upload defaults from isolated config
  # -------------------------------------------------------------------------
  registry-origin-defaults-workflow = testing.mkVMTest {
    name = "apm-registry-origin-defaults-workflow";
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
        JQ="${pkgs.jq}/bin/jq"
        IP="${pkgs.iproute2}/sbin/ip"
      ''
      + builtins.readFile ./_origin-defaults.bash;
  };
}
