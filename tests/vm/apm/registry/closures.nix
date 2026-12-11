# Registry VM checks for closures workflows.
{
  testing,
  pkgs,
  fixtures,
  setupNixPublishEnv,
  closureLeafTool,
  closureRootTool,
  closureWorkflowDeps,
}: let
  closuresBody = builtins.readFile ./_closures.bash;
in {
  closure-generate = testing.mkVMTest {
    name = "apm-closure-generate";
    rootfsDeps = closureWorkflowDeps ++ [pkgs.jq];
    memory = 1024;
    testScript =
      ''
        ${fixtures.setupPreamble}
        ${setupNixPublishEnv}
        LEAF_STORE="${closureLeafTool}"
        ROOT_STORE="${closureRootTool}"
        JQ="${pkgs.jq}/bin/jq"
      ''
      + closuresBody
      + "\nrun_closure_generate\n";
  };

  closure-verify = testing.mkVMTest {
    name = "apm-closure-verify";
    rootfsDeps = closureWorkflowDeps;
    memory = 1024;
    testScript =
      ''
        ${fixtures.setupPreamble}
        ${setupNixPublishEnv}
        LEAF_STORE="${closureLeafTool}"
        ROOT_STORE="${closureRootTool}"
      ''
      + closuresBody
      + "\nrun_closure_verify\n";
  };
}
