# Registry VM checks for channels workflows.
{
  testing,
  pkgs,
  fixtures,
  maintainerWorkflowDeps,
  setupNixPublishEnv,
  closureLeafTool,
  closureRootTool,
  closureLeafToolV2,
  closureRootToolV2,
  closureLeafToolV3,
  closureRootToolV3,
}: {
  # -------------------------------------------------------------------------
  # registry-channel-workflow — Signed channel rollout and consumer upgrade
  # -------------------------------------------------------------------------
  registry-channel-workflow = testing.mkVMTest {
    name = "apm-registry-channel-workflow";
    rootfsDeps =
      maintainerWorkflowDeps
      ++ [
        pkgs.jq
        closureLeafTool
        closureRootTool
        closureLeafToolV2
        closureRootToolV2
        closureLeafToolV3
        closureRootToolV3
      ];
    memory = 2048;
    testScript =
      ''
        ${fixtures.setupPreamble}
        ${setupNixPublishEnv}
        TOOL_V1_STORE="${closureRootTool}"
        TOOL_V1_DEP_STORE="${closureLeafTool}"
        TOOL_V2_STORE="${closureRootToolV2}"
        TOOL_V2_DEP_STORE="${closureLeafToolV2}"
        TOOL_V3_STORE="${closureRootToolV3}"
        TOOL_V3_DEP_STORE="${closureLeafToolV3}"
        JQ="${pkgs.jq}/bin/jq"
        IP="${pkgs.iproute2}/sbin/ip"
      ''
      + builtins.readFile ./_channels/_publish-and-v1-install.bash
      + "\n"
      + builtins.readFile ./_channels/_rollout-v2-and-v3.bash;
  };
}
