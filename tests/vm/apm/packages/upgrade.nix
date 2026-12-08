# Packages VM checks for upgrade workflows.
{
  testing,
  pkgs,
  fixtures,
  upgradeAlphaV1,
  upgradeAlphaV2,
  upgradeBetaV1,
  upgradeBetaV2,
  realUpgradeDeps,
  setupNixEnv,
}: {
  # -------------------------------------------------------------------------
  # 10. upgrade-package — Upgrade package to newer version
  # -------------------------------------------------------------------------
  upgrade-package = testing.mkVMTest {
    name = "apm-upgrade-package";
    rootfsDeps = realUpgradeDeps;
    memory = 1024;
    testScript =
      ''
        ${fixtures.setupPreamble}
        ${setupNixEnv}
        ALPHA_V1_STORE="${upgradeAlphaV1}"
        ALPHA_V2_STORE="${upgradeAlphaV2}"
        BETA_V1_STORE="${upgradeBetaV1}"
        BETA_V2_STORE="${upgradeBetaV2}"
        IP="${pkgs.iproute2}/sbin/ip"
      ''
      + builtins.readFile ./_upgrade.bash;
  };
}
