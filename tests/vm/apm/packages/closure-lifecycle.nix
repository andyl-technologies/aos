# Packages VM checks for closure lifecycle workflows.
{
  testing,
  pkgs,
  fixtures,
  realLifecycleDeps,
  setupNixEnv,
}: {
  # -------------------------------------------------------------------------
  # 12. package-real-closure-lifecycle — Install/upgrade/rollback real closure
  # -------------------------------------------------------------------------
  package-real-closure-lifecycle = testing.mkVMTest {
    name = "apm-package-real-closure-lifecycle";
    rootfsDeps = realLifecycleDeps;
    memory = 2048;
    testScript =
      ''
        ${fixtures.setupPreamble}
        ${setupNixEnv}
        RUNTIME_V1_STORE="${pkgs.oniguruma}"
        TOOL_V1_STORE="${pkgs.jq}"
        RUNTIME_V2_STORE="${pkgs.pcre2}"
        TOOL_V2_STORE="${pkgs.git}"
        IP="${pkgs.iproute2}/sbin/ip"
      ''
      + builtins.readFile ./_closure-lifecycle.bash;
  };
}
