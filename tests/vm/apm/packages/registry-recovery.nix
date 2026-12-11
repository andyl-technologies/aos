# Packages VM checks for registry recovery workflows.
{
  testing,
  pkgs,
  fixtures,
  installBasicTool,
  realInstallDeps,
  setupNixEnv,
}: {
  # -------------------------------------------------------------------------
  # 8. registry-readd-heals-orphans — Re-add registry after orphaning packages
  # -------------------------------------------------------------------------
  registry-readd-heals-orphans = testing.mkVMTest {
    name = "apm-registry-readd-heals-orphans";
    rootfsDeps = realInstallDeps;
    memory = 1024;
    testScript =
      ''
        ${fixtures.setupPreamble}
        ${setupNixEnv}
        TOOL_STORE="${installBasicTool}"
        JQ="${pkgs.jq}/bin/jq"
        IP="${pkgs.iproute2}/sbin/ip"
      ''
      + builtins.readFile ./_registry-recovery.bash;
  };
}
