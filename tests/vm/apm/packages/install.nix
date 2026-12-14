# Packages VM checks for install workflows.
{
  testing,
  pkgs,
  fixtures,
  installBasicTool,
  installDepTool,
  installWithDepsTool,
  realInstallDeps,
  setupNixEnv,
}: {
  # -------------------------------------------------------------------------
  # 1. install-basic — Install a real package from a generated cache
  # -------------------------------------------------------------------------
  install-basic = testing.mkVMTest {
    name = "apm-install-basic";
    rootfsDeps = realInstallDeps;
    memory = 1024;
    testScript =
      ''
        ${fixtures.setupPreamble}
        ${setupNixEnv}
        BASIC_STORE="${installBasicTool}"
        IP="${pkgs.iproute2}/sbin/ip"
      ''
      + builtins.readFile ./_install/_basic.bash
      + "\nrun_install_basic\n";
  };

  # -------------------------------------------------------------------------
  # 2. install-with-deps — Install multiple real package roots with dependencies
  # -------------------------------------------------------------------------
  install-with-deps = testing.mkVMTest {
    name = "apm-install-with-deps";
    rootfsDeps = realInstallDeps;
    memory = 1024;
    testScript =
      ''
        ${fixtures.setupPreamble}
        ${setupNixEnv}
        BASIC_STORE="${installBasicTool}"
        DEP_STORE="${installDepTool}"
        WRAPPER_STORE="${installWithDepsTool}"
        IP="${pkgs.iproute2}/sbin/ip"
      ''
      + builtins.readFile ./_install/_with-deps.bash
      + "\nrun_install_with_deps\n";
  };

  # -------------------------------------------------------------------------
  # 3. install-already-in-sysroot — Package already provided by sysroot
  # -------------------------------------------------------------------------
  install-already-in-sysroot = testing.mkVMTest {
    name = "apm-install-already-in-sysroot";
    rootfsDeps = fixtures.commonDeps;
    memory = 512;
    testScript =
      ''
        ${fixtures.setupPreamble}
      ''
      + builtins.readFile ./_install/_basic.bash
      + "\nrun_install_already_in_sysroot\n";
  };
}
