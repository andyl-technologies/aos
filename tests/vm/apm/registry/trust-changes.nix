# Registry VM checks for trust changes workflows.
{
  testing,
  pkgs,
  fixtures,
}: let
  trustChangesBody = builtins.readFile ./_trust-changes.bash;
in {
  registry-trust-keys-workflow = testing.mkVMTest {
    name = "apm-registry-trust-keys-workflow";
    rootfsDeps = fixtures.commonDeps;
    memory = 512;
    testScript =
      ''
        ${fixtures.setupPreamble}
      ''
      + trustChangesBody
      + "\nrun_registry_trust_keys_workflow\n";
  };

  registry-change-workflow = testing.mkVMTest {
    name = "apm-registry-change-workflow";
    rootfsDeps = fixtures.commonDeps ++ [pkgs.jq];
    memory = 512;
    testScript =
      ''
        ${fixtures.setupPreamble}
        JQ="${pkgs.jq}/bin/jq"
      ''
      + trustChangesBody
      + "\nrun_registry_change_workflow\n";
  };
}
