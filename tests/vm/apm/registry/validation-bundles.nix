# Registry VM checks for validation bundles workflows.
{
  testing,
  pkgs,
  fixtures,
  setupNixPublishEnv,
  closureLeafTool,
  closureRootTool,
  closureWorkflowDeps,
}: let
  validationBundlesBody = builtins.readFile ./_validation-bundles.bash;
in {
  registry-validate = testing.mkVMTest {
    name = "apm-registry-validate";
    rootfsDeps = closureWorkflowDeps;
    memory = 1024;
    testScript =
      ''
        ${fixtures.setupPreamble}
        ${setupNixPublishEnv}
        LEAF_STORE="${closureLeafTool}"
      ''
      + validationBundlesBody
      + "\nrun_registry_validate\n";
  };

  registry-bundle = testing.mkVMTest {
    name = "apm-registry-signed-tag-clean-break";
    rootfsDeps = closureWorkflowDeps ++ [pkgs.openssh];
    memory = 1024;
    testScript =
      ''
        ${fixtures.setupPreamble}
        ${setupNixPublishEnv}
        TAG_STORE="${closureRootTool}"
        TAG_DEP_STORE="${closureLeafTool}"
      ''
      + validationBundlesBody
      + "\nrun_registry_bundle\n";
  };
}
