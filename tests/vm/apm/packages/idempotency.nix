# Packages VM checks for idempotency workflows.
{
  testing,
  pkgs,
  fixtures,
  idempotentTool,
  idempotentWrapper,
  realIdempotentDeps,
  setupNixEnv,
}: {
  # -------------------------------------------------------------------------
  # 4. install-idempotent — Second install is a no-op
  # -------------------------------------------------------------------------
  install-idempotent = testing.mkVMTest {
    name = "apm-install-idempotent";
    rootfsDeps = realIdempotentDeps;
    memory = 1024;
    testScript =
      ''
        ${fixtures.setupPreamble}
        ${setupNixEnv}
        IDEMP_STORE="${idempotentTool}"
        WRAPPER_STORE="${idempotentWrapper}"
        IP="${pkgs.iproute2}/sbin/ip"
      ''
      + builtins.readFile ./_idempotency.bash;
  };
}
