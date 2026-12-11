# Registry VM checks for publish workflows.
{
  testing,
  pkgs,
  aosPkg,
  fixtures,
  publishDeps,
  publishSysrootImage,
  publishSysrootDisk,
  publishSysrootInfo,
  setupNixPublishEnv,
  setupAltNixPublishEnv,
}: let
  publishBody = builtins.readFile ./_publish.bash;
in {
  registry-publish = testing.mkVMTest {
    name = "apm-registry-publish";
    rootfsDeps = publishDeps ++ [pkgs.jq];
    memory = 512;
    testScript =
      ''
        ${fixtures.setupPreamble}
        ${setupNixPublishEnv}
        AOS_PKG="${aosPkg}"
        CURL_PKG="${pkgs.curl}"
        JQ="${pkgs.jq}/bin/jq"
      ''
      + publishBody
      + "\nrun_registry_publish\n";
  };

  registry-publish-alt-nix-state = testing.mkVMTest {
    name = "apm-registry-publish-alt-nix-state";
    rootfsDeps = publishDeps;
    memory = 1024;
    testScript =
      ''
        ${fixtures.setupPreamble}
        ${setupAltNixPublishEnv}
        AOS_PKG="${aosPkg}"
      ''
      + publishBody
      + "\nrun_registry_publish_alt_nix_state\n";
  };

  registry-publish-sysroot = testing.mkVMTest {
    name = "apm-registry-publish-sysroot";
    rootfsDeps =
      publishDeps
      ++ [
        publishSysrootImage
        publishSysrootDisk
        publishSysrootInfo
      ];
    memory = 512;
    testScript =
      ''
        ${fixtures.setupPreamble}
        ${setupNixPublishEnv}
        AOS_PKG="${aosPkg}"
        PUBLISH_SYSROOT_IMAGE="${publishSysrootImage}"
        PUBLISH_SYSROOT_DISK="${publishSysrootDisk}"
        PUBLISH_SYSROOT_INFO="${publishSysrootInfo}"
      ''
      + publishBody
      + "\nrun_registry_publish_sysroot\n";
  };
}
