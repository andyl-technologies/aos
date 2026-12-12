# Registry VM checks for unpublish workflows.
{
  testing,
  pkgs,
  fixtures,
  setupNixPublishEnv,
  closureLeafTool,
  closureRootTool,
  retireDepTool,
  retireTool,
  closureWorkflowDeps,
}: {
  # -------------------------------------------------------------------------
  # registry-unpublish — Selectively remove versions and platforms
  # -------------------------------------------------------------------------
  registry-unpublish = testing.mkVMTest {
    name = "apm-registry-unpublish";
    rootfsDeps =
      closureWorkflowDeps
      ++ [
        pkgs.iproute2
        pkgs.jq
        pkgs.python3
        pkgs.zstd
      ];
    memory = 1024;
    testScript =
      ''
        ${fixtures.setupPreamble}
        ${setupNixPublishEnv}
        LEAF_STORE="${closureLeafTool}"
        ROOT_STORE="${closureRootTool}"
        RETIRE_DEP_STORE="${retireDepTool}"
        RETIRE_STORE="${retireTool}"
        JQ="${pkgs.jq}/bin/jq"
        IP="${pkgs.iproute2}/sbin/ip"
      ''
      + builtins.readFile ./_unpublish/_publish-and-install.bash
      + "\n"
      + builtins.readFile ./_unpublish/_unpublish-and-verify.bash;
  };
}
