# Packages VM checks for remove workflows.
{
  testing,
  pkgs,
  fixtures,
  idempotentTool,
  removeLeftTool,
  removeRightTool,
  removeBasicTool,
  realRemoveDeps,
  setupNixEnv,
}: {
  # -------------------------------------------------------------------------
  # 7. remove-basic — Remove a real installed package
  # -------------------------------------------------------------------------
  remove-basic = testing.mkVMTest {
    name = "apm-remove-basic";
    rootfsDeps = realRemoveDeps;
    memory = 1024;
    testScript =
      ''
        ${fixtures.setupPreamble}
        ${setupNixEnv}
        REMOVE_STORE="${removeBasicTool}"
        IP="${pkgs.iproute2}/sbin/ip"
      ''
      + builtins.readFile ./_remove/_basic.bash
      + "\nrun_remove_basic\n";
  };

  # -------------------------------------------------------------------------
  # 9. remove-autoremove — Remove with configured autoremove/gc
  # -------------------------------------------------------------------------
  remove-autoremove = testing.mkVMTest {
    name = "apm-remove-autoremove";
    rootfsDeps = realRemoveDeps;
    memory = 1024;
    testScript =
      ''
        ${fixtures.setupPreamble}
        ${setupNixEnv}
        DEP_STORE="${idempotentTool}"
        LEFT_STORE="${removeLeftTool}"
        RIGHT_STORE="${removeRightTool}"
        IP="${pkgs.iproute2}/sbin/ip"
      ''
      + builtins.readFile ./_remove/_autoremove.bash
      + "\nrun_remove_autoremove\n";
  };
}
