# Registry VM checks for lifecycle workflows.
{
  testing,
  pkgs,
  fixtures,
}: let
  lifecycleBody = builtins.readFile ./_lifecycle.bash;
in {
  registry-create = testing.mkVMTest {
    name = "apm-registry-create";
    rootfsDeps = fixtures.commonDeps;
    memory = 512;
    testScript =
      ''
        ${fixtures.setupPreamble}
      ''
      + lifecycleBody
      + "\nrun_registry_create\n";
  };

  registry-add-clone = testing.mkVMTest {
    name = "apm-registry-add-clone";
    rootfsDeps = fixtures.commonDeps;
    memory = 512;
    testScript =
      ''
        ${fixtures.setupPreamble}
        ${fixtures.mkRemoteRegistry}
      ''
      + lifecycleBody
      + "\nrun_registry_add_clone\n";
  };

  registry-add-no-clone-publish-hint = testing.mkVMTest {
    name = "apm-registry-add-no-clone-publish-hint";
    rootfsDeps = fixtures.commonDeps;
    memory = 512;
    testScript =
      ''
        ${fixtures.setupPreamble}
        ${fixtures.mkRemoteRegistry}
      ''
      + lifecycleBody
      + "\nrun_registry_add_no_clone_publish_hint\n";
  };

  registry-remove = testing.mkVMTest {
    name = "apm-registry-remove";
    rootfsDeps = fixtures.commonDeps;
    memory = 512;
    testScript =
      ''
        ${fixtures.setupPreamble}
      ''
      + lifecycleBody
      + "\nrun_registry_remove\n";
  };

  registry-remove-unprivileged = testing.mkVMTest {
    name = "apm-registry-remove-unprivileged";
    rootfsDeps = fixtures.commonDeps;
    memory = 512;
    testScript =
      ''
        ${fixtures.setupPreamble}
      ''
      + lifecycleBody
      + "\nrun_registry_remove_unprivileged\n";
  };

  registry-stage-administration = testing.mkVMTest {
    name = "apm-registry-stage-administration";
    rootfsDeps = fixtures.commonDeps ++ [pkgs.jq];
    memory = 512;
    testScript =
      ''
        ${fixtures.setupPreamble}
      ''
      + lifecycleBody
      + "\nrun_registry_stage_administration\n";
  };
}
