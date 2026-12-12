# Shared derivations and environment setup for the registry VM workflows.
{
  pkgs,
  aosPkg,
}: let
  fixtures = import ../fixtures.nix {inherit pkgs aosPkg;};
  inherit (fixtures) nixRuntimeDeps nixLibPath;
  publishDeps = fixtures.commonDeps ++ nixRuntimeDeps;
  imageFixtures = import ../image-fixtures.nix {inherit pkgs;};
  publishSysrootImage = imageFixtures.imageRaw;
  publishSysrootDisk = imageFixtures.imageRawDisk;
  publishSysrootInfo = imageFixtures.imageRawInfo;
  maintainerWorkflowDeps =
    publishDeps
    ++ [
      pkgs.findutils
      pkgs.iproute2
      pkgs.openssh
      pkgs.python3
      pkgs.zstd
    ];
  setupNixPublishEnv = fixtures.setupNixEnv;
  setupAltNixPublishEnv = fixtures.mkSetupAltNixEnv {
    stateDir = "/tmp/apr-alt-nix-state/var/nix";
  };
  mkRegistryTool = {
    pname,
    version,
    program ? pname,
  }:
    fixtures.mkDummyPkg {inherit pname version program;};
  mkClosureRoot = {
    pname ? "closure-root",
    version,
    leaf,
  }:
    fixtures.mkDummyPkg {
      inherit pname version;
      program = "closure-root";
      runtimeDeps = [leaf];
      body = ''
        leaf_output="$(${leaf}/bin/closure-leaf)"
        printf "closure-root ${version} via %s\n" "$leaf_output"
      '';
    };
  closureLeafTool = mkRegistryTool {
    pname = "closure-leaf";
    version = "1.0.0";
  };
  closureRootTool = mkClosureRoot {
    version = "1.0.0";
    leaf = closureLeafTool;
  };
  closureRootSourceTool = mkClosureRoot {
    pname = "closure-root-source";
    version = "1.0.0";
    leaf = closureLeafTool;
  };
  closureLeafToolV2 = mkRegistryTool {
    pname = "closure-leaf";
    version = "2.0.0";
  };
  closureRootToolV2 = mkClosureRoot {
    version = "2.0.0";
    leaf = closureLeafToolV2;
  };
  closureRootSourceToolV2 = mkClosureRoot {
    pname = "closure-root-source";
    version = "2.0.0";
    leaf = closureLeafToolV2;
  };
  closureLeafToolV3 = mkRegistryTool {
    pname = "closure-leaf";
    version = "3.0.0";
  };
  closureRootToolV3 = mkClosureRoot {
    version = "3.0.0";
    leaf = closureLeafToolV3;
  };
  mkSignedLeafTool = version:
    mkRegistryTool {
      pname = "signed-leaf";
      inherit version;
      program = "signed-leaf";
    };
  mkSignedRootTool = {
    version,
    leaf,
  }:
    fixtures.mkDummyPkg {
      pname = "signed-tool";
      inherit version;
      runtimeDeps = [leaf];
      body = ''
        leaf_output="$(${leaf}/bin/signed-leaf)"
        printf "signed-tool ${version} via %s\n" "$leaf_output"
      '';
      extraScript = ''
        mkdir -p "$out/share/signed-tool"
        printf '%s\n' "signed-tool payload ${version}" \
          > "$out/share/signed-tool/payload.txt"
      '';
    };
  signedLeafToolV1 = mkSignedLeafTool "1.0.0";
  signedToolV1 = mkSignedRootTool {
    version = "1.0.0";
    leaf = signedLeafToolV1;
  };
  signedLeafToolV2 = mkSignedLeafTool "2.0.0";
  signedToolV2 = mkSignedRootTool {
    version = "2.0.0";
    leaf = signedLeafToolV2;
  };
  signedLeafToolV3 = mkSignedLeafTool "3.0.0";
  signedToolV3 = mkSignedRootTool {
    version = "3.0.0";
    leaf = signedLeafToolV3;
  };
  signedLeafToolV4 = mkSignedLeafTool "4.0.0";
  signedToolV4 = mkSignedRootTool {
    version = "4.0.0";
    leaf = signedLeafToolV4;
  };
  signedLeafToolV5 = mkSignedLeafTool "5.0.0";
  signedToolV5 = mkSignedRootTool {
    version = "5.0.0";
    leaf = signedLeafToolV5;
  };
  maintRunnerDepTool = mkRegistryTool {
    pname = "maint-runner-dep";
    version = "1.0.0";
  };
  maintRunnerTool = fixtures.mkDummyPkg {
    pname = "maint-runner";
    version = "1.0.0";
    runtimeDeps = [maintRunnerDepTool];
    body = ''
      dep_output="$(${maintRunnerDepTool}/bin/maint-runner-dep)"
      printf "maint-runner 1.0.0 via %s\n" "$dep_output"
    '';
    extraScript = ''
      mkdir -p "$out/share/maint-runner"
      ln -s maint-runner "$out/bin/maint-runner-link"
      dd if=/dev/zero of="$out/share/maint-runner/payload.bin" \
        bs=1M count=12
      ln -s . "$out/share/maint-runner/current"
    '';
  };
  retireDepTool = mkRegistryTool {
    pname = "retire-dep";
    version = "1.0.0";
  };
  retireTool = fixtures.mkDummyPkg {
    pname = "retire-tool";
    version = "1.0.0";
    runtimeDeps = [retireDepTool];
    body = ''
      dep_output="$(${retireDepTool}/bin/retire-dep)"
      printf "retire-tool 1.0.0 via %s\n" "$dep_output"
    '';
  };
  closureWorkflowDeps =
    publishDeps
    ++ [
      closureLeafTool
      closureRootTool
      retireDepTool
      retireTool
    ];
in {
  inherit
    fixtures
    publishDeps
    publishSysrootImage
    publishSysrootDisk
    publishSysrootInfo
    maintainerWorkflowDeps
    setupNixPublishEnv
    setupAltNixPublishEnv
    closureLeafTool
    closureRootTool
    closureRootSourceTool
    closureLeafToolV2
    closureRootToolV2
    closureRootSourceToolV2
    closureLeafToolV3
    closureRootToolV3
    signedLeafToolV1
    signedToolV1
    signedLeafToolV2
    signedToolV2
    signedLeafToolV3
    signedToolV3
    signedLeafToolV4
    signedToolV4
    signedLeafToolV5
    signedToolV5
    maintRunnerDepTool
    maintRunnerTool
    retireDepTool
    retireTool
    closureWorkflowDeps
    ;
}
