# Registry VM checks for signed commits workflows.
{
  testing,
  pkgs,
  fixtures,
  maintainerWorkflowDeps,
  setupNixPublishEnv,
  signedLeafToolV1,
  signedToolV1,
  signedLeafToolV2,
  signedToolV2,
  signedLeafToolV3,
  signedToolV3,
  signedLeafToolV4,
  signedToolV4,
  signedLeafToolV5,
  signedToolV5,
}: {
  # -------------------------------------------------------------------------
  # registry-signed-commit-trust — Trusted commit signatures for git sync
  # -------------------------------------------------------------------------
  registry-signed-commit-trust = testing.mkVMTest {
    name = "apm-registry-signed-commit-trust";
    rootfsDeps =
      maintainerWorkflowDeps
      ++ [
        signedLeafToolV1
        signedToolV1
        signedLeafToolV2
        signedToolV2
        signedLeafToolV3
        signedToolV3
        signedLeafToolV4
        signedToolV4
        signedLeafToolV5
        signedToolV5
      ];
    memory = 2048;
    testScript =
      ''
        ${fixtures.setupPreamble}
        ${setupNixPublishEnv}
        TOOL_V1_STORE="${signedToolV1}"
        TOOL_V1_DEP_STORE="${signedLeafToolV1}"
        TOOL_V2_STORE="${signedToolV2}"
        TOOL_V2_DEP_STORE="${signedLeafToolV2}"
        TOOL_V3_STORE="${signedToolV3}"
        TOOL_V3_DEP_STORE="${signedLeafToolV3}"
        TOOL_V4_STORE="${signedToolV4}"
        TOOL_V4_DEP_STORE="${signedLeafToolV4}"
        TOOL_V5_STORE="${signedToolV5}"
        TOOL_V5_DEP_STORE="${signedLeafToolV5}"
        IP="${pkgs.iproute2}/sbin/ip"
      ''
      + builtins.readFile ./_signed-commits/_helpers.bash
      + "\n"
      + builtins.readFile ./_signed-commits/_initial-and-wrong-key.bash
      + "\n"
      + builtins.readFile ./_signed-commits/_rotation-and-retirement.bash;
  };
}
