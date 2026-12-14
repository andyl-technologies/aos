# Registry VM checks for static origin workflows.
{
  testing,
  pkgs,
  fixtures,
  maintainerWorkflowDeps,
  setupNixPublishEnv,
  closureLeafTool,
  closureRootTool,
  closureRootSourceTool,
  closureLeafToolV2,
  closureRootToolV2,
  closureRootSourceToolV2,
}: {
  # -------------------------------------------------------------------------
  # registry-release-static-origin-closure — Release-uploaded origin + closure
  # -------------------------------------------------------------------------
  registry-release-static-origin-closure = testing.mkVMTest {
    name = "apm-registry-release-static-origin-closure";
    rootfsDeps =
      maintainerWorkflowDeps
      ++ [
        pkgs.jq
        closureLeafTool
        closureRootTool
        closureRootSourceTool
        closureLeafToolV2
        closureRootToolV2
        closureRootSourceToolV2
      ];
    memory = 2048;
    testScript =
      ''
        ${fixtures.setupPreamble}
        ${setupNixPublishEnv}
        LEAF_STORE="${closureLeafTool}"
        ROOT_STORE="${closureRootTool}"
        ROOT_SOURCE_STORE="${closureRootSourceTool}"
        LEAF_V2_STORE="${closureLeafToolV2}"
        ROOT_V2_STORE="${closureRootToolV2}"
        ROOT_V2_SOURCE_STORE="${closureRootSourceToolV2}"
        JQ="${pkgs.jq}/bin/jq"
        IP="${pkgs.iproute2}/sbin/ip"
      ''
      + builtins.readFile ./_static-origin/_setup-and-stock-nix.bash
      + "\n"
      + builtins.readFile ./_static-origin/_download-and-install.bash
      + "\n"
      + builtins.readFile ./_static-origin/_upgrade-v2.bash;
  };
}
