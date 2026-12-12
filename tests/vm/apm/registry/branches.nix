# Registry VM checks for branches workflows.
{
  testing,
  pkgs,
  fixtures,
  setupNixPublishEnv,
  closureLeafTool,
  closureRootTool,
  closureWorkflowDeps,
}: {
  # -------------------------------------------------------------------------
  # registry-branch-workflow — Branch create, switch, merge modes, pull
  # -------------------------------------------------------------------------
  registry-branch-workflow = testing.mkVMTest {
    name = "apm-registry-branch-workflow";
    rootfsDeps = closureWorkflowDeps ++ [pkgs.jq];
    memory = 1024;
    testScript =
      ''
        ${fixtures.setupPreamble}
        ${setupNixPublishEnv}
        FEATURE_STORE="${closureRootTool}"
        FEATURE_DEP_STORE="${closureLeafTool}"
        JQ="${pkgs.jq}/bin/jq"
      ''
      + builtins.readFile ./_branches/_helpers.bash
      + "\n"
      + builtins.readFile ./_branches/_create-switch-ff.bash
      + "\n"
      + builtins.readFile ./_branches/_merge-modes.bash
      + "\n"
      + builtins.readFile ./_branches/_pull-and-rebase.bash;
  };
}
