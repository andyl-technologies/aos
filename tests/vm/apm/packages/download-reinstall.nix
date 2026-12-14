# Packages VM checks for download reinstall workflows.
{
  testing,
  pkgs,
  fixtures,
  idempotentTool,
  downloadOnlyWrapper,
  reinstallTool,
  reinstallPeerTool,
  realDownloadOnlyDeps,
  realReinstallDeps,
  setupNixEnv,
}: {
  # -------------------------------------------------------------------------
  # 5. download-only-package — Download without importing or activating
  # -------------------------------------------------------------------------
  download-only-package = testing.mkVMTest {
    name = "apm-download-only-package";
    rootfsDeps = realDownloadOnlyDeps;
    memory = 1024;
    testScript =
      ''
        ${fixtures.setupPreamble}
        ${setupNixEnv}
        DEP_STORE="${idempotentTool}"
        WRAPPER_STORE="${downloadOnlyWrapper}"
        IP="${pkgs.iproute2}/sbin/ip"
      ''
      + builtins.readFile ./_download-reinstall/_download-only.bash
      + "\nrun_download_only_package\n";
  };

  # -------------------------------------------------------------------------
  # 6. reinstall-package — Reinstall downloads and creates a new generation
  # -------------------------------------------------------------------------
  reinstall-package = testing.mkVMTest {
    name = "apm-reinstall-package";
    rootfsDeps = realReinstallDeps;
    memory = 1024;
    testScript =
      ''
        ${fixtures.setupPreamble}
        ${setupNixEnv}
        TOOL_STORE="${reinstallTool}"
        PEER_STORE="${reinstallPeerTool}"
        IP="${pkgs.iproute2}/sbin/ip"
      ''
      + builtins.readFile ./_download-reinstall/_reinstall.bash
      + "\nrun_reinstall_package\n";
  };
}
