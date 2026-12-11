# Packages VM checks for alternate state workflows.
{
  testing,
  pkgs,
  fixtures,
  sourcefulV1,
  sourceVerifyAltDeps,
  gcAltDeps,
  setupAltNixEnv,
  setupEmptyAltNixGcEnv,
}: {
  # -------------------------------------------------------------------------
  # 13. source-verify-alt-nix-state — Source and verify with re-rooted Nix state
  # -------------------------------------------------------------------------
  source-verify-alt-nix-state = testing.mkVMTest {
    name = "apm-source-verify-alt-nix-state";
    rootfsDeps = sourceVerifyAltDeps;
    memory = 1024;
    testScript =
      ''
        ${fixtures.setupPreamble}
        ${setupAltNixEnv}
        SOURCE_STORE="${sourcefulV1}"
        IP="${pkgs.iproute2}/sbin/ip"
      ''
      + builtins.readFile ./_alternate-state.bash
      + "\nrun_source_verify_alt_nix_state\n";
  };

  # -------------------------------------------------------------------------
  # 14. gc-alt-nix-state — GC with re-rooted Nix state
  # -------------------------------------------------------------------------
  gc-alt-nix-state = testing.mkVMTest {
    name = "apm-gc-alt-nix-state";
    rootfsDeps = gcAltDeps;
    memory = 512;
    testScript =
      ''
        ${fixtures.setupPreamble}
        ${setupEmptyAltNixGcEnv}
        JQ="${pkgs.jq}/bin/jq"
      ''
      + builtins.readFile ./_alternate-state.bash
      + "\nrun_gc_alt_nix_state\n";
  };
}
