# tests/vm/apm/system.nix — System update lifecycle VM tests
#
# Verifies the full system generation management lifecycle: install, upgrade,
# rollback, activation, service diffing, /etc management, and sysroot
# containment tracking.
#
# These tests run apm in a headless Firecracker microVM with mock toplevels.
# The toplevels are real Nix derivations containing etc/ directories and
# systemd unit stubs. The install workflow publishes a real
# sysroot registry entry through APR and downloads it through a generated cache;
# the rollback/diff tests still seed focused generation state directly.
#
# These focused fixtures exercise generation-state and containment behavior.
# Checked live provider transitions are covered by the ability qualification
# tests, which supply authenticated provider packages and runtime authority.
{
  testing,
  apm,
  pkgs,
}: let
  systemFixtures = import ./_system-fixtures.nix {inherit apm pkgs;};
  inherit
    (systemFixtures)
    testDeps
    systemInstallWorkflowDeps
    toplevelV1
    toplevelV2
    toplevelV3
    registryV2
    registryV3
    registryWithPkgX
    mkSystemPreamble
    setupRealSystemInstallWorkflow
    stateV1
    stateV1V2
    stateV1V2V3
    stateV1File
    stateV1V2File
    stateV1V2V3File
    ;

  systemBody = builtins.readFile ./_system.bash;
in {
  system-install = testing.mkVMTest {
    name = "apm-system-install";
    rootfsDeps = systemInstallWorkflowDeps;
    memory = 1024;
    testScript =
      ''
        ${setupRealSystemInstallWorkflow}
      ''
      + systemBody
      + "\nrun_system_install\n";
  };

  system-registry-mirror-scope = testing.mkVMTest {
    name = "apm-system-registry-mirror-scope";
    rootfsDeps = systemInstallWorkflowDeps;
    memory = 1024;
    testScript =
      ''
        ${setupRealSystemInstallWorkflow}
      ''
      + systemBody
      + "\nrun_system_registry_mirror_scope\n";
  };

  system-upgrade = testing.mkVMTest {
    name = "apm-system-upgrade";
    rootfsDeps = testDeps ++ [registryV2 toplevelV1 toplevelV2 stateV1File];
    memory = 1024;
    testScript =
      ''
        ${mkSystemPreamble {
          registryPath = registryV2;
          stateJson = stateV1;
        }}
        APM_BIN="${apm}/bin/apm"
        JQ_BIN="${pkgs.jq}/bin/jq"
        TOPLEVEL_V1="${toplevelV1}"
      ''
      + systemBody
      + "\nrun_system_upgrade\n";
  };

  system-rollback = testing.mkVMTest {
    name = "apm-system-rollback";
    rootfsDeps = testDeps ++ [registryV2 toplevelV1 toplevelV2 stateV1V2File];
    memory = 1024;
    testScript =
      ''
        ${mkSystemPreamble {
          registryPath = registryV2;
          stateJson = stateV1V2;
        }}
        APM_BIN="${apm}/bin/apm"
        JQ_BIN="${pkgs.jq}/bin/jq"
        TOPLEVEL_V1="${toplevelV1}"
        TOPLEVEL_V2="${toplevelV2}"
      ''
      + systemBody
      + "\nrun_system_rollback\n";
  };

  system-rollback-generation = testing.mkVMTest {
    name = "apm-system-rollback-generation";
    rootfsDeps = testDeps ++ [registryV3 toplevelV1 toplevelV2 toplevelV3 stateV1V2V3File];
    memory = 1024;
    testScript =
      ''
        ${mkSystemPreamble {
          registryPath = registryV3;
          stateJson = stateV1V2V3;
        }}
        APM_BIN="${apm}/bin/apm"
        JQ_BIN="${pkgs.jq}/bin/jq"
        TOPLEVEL_V1="${toplevelV1}"
        TOPLEVEL_V2="${toplevelV2}"
        TOPLEVEL_V3="${toplevelV3}"
      ''
      + systemBody
      + "\nrun_system_rollback_generation\n";
  };

  system-activation-services = testing.mkVMTest {
    name = "apm-system-activation-services";
    rootfsDeps = testDeps ++ [registryV2 toplevelV1 toplevelV2 stateV1V2File];
    memory = 1024;
    testScript =
      ''
        ${mkSystemPreamble {
          registryPath = registryV2;
          stateJson = stateV1V2;
        }}
        TOPLEVEL_V1="${toplevelV1}"
        TOPLEVEL_V2="${toplevelV2}"
      ''
      + systemBody
      + "\nrun_system_activation_services\n";
  };

  system-activation-etc = testing.mkVMTest {
    name = "apm-system-activation-etc";
    rootfsDeps = testDeps ++ [registryV2 toplevelV1 toplevelV2 stateV1V2File];
    memory = 1024;
    testScript =
      ''
        ${mkSystemPreamble {
          registryPath = registryV2;
          stateJson = stateV1V2;
        }}
        APM_BIN="${apm}/bin/apm"
        JQ_BIN="${pkgs.jq}/bin/jq"
        TOPLEVEL_V1="${toplevelV1}"
        TOPLEVEL_V2="${toplevelV2}"
      ''
      + systemBody
      + "\nrun_system_activation_etc\n";
  };

  system-containment-after-upgrade = testing.mkVMTest {
    name = "apm-system-containment";
    rootfsDeps = testDeps ++ [registryWithPkgX toplevelV1 toplevelV2 stateV1File];
    memory = 1024;
    testScript =
      ''
        ${mkSystemPreamble {
          registryPath = registryWithPkgX;
          stateJson = stateV1;
        }}
        APM_BIN="${apm}/bin/apm"
        TOPLEVEL_V1="${toplevelV1}"
        TOPLEVEL_V2="${toplevelV2}"
      ''
      + systemBody
      + "\nrun_system_containment_after_upgrade\n";
  };
}
