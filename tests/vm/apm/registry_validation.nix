# tests/vm/apm/registry_validation.nix -- Registry production-validation VM tests
#
# These checks turn the registry validation runbook into repeatable VM tests.
# They run inside headless Firecracker VMs on a KVM builder, not on developer
# laptops.
{
  testing,
  pkgs,
  aosPkg,
}: let
  fixtures = import ./fixtures.nix {inherit pkgs aosPkg;};
  gitFloor = pkgs."git-2_42";

  backendLeafTool = fixtures.mkDummyPkg {
    pname = "registry-backend-leaf";
    version = "1.0.0";
  };
  backendRootTool = fixtures.mkDummyPkg {
    pname = "registry-backend-root";
    version = "1.0.0";
    runtimeDeps = [backendLeafTool];
    body = ''
      leaf_output="$(${backendLeafTool}/bin/registry-backend-leaf)"
      printf "registry-backend-root via %s\n" "$leaf_output"
    '';
  };

  validationDeps =
    fixtures.commonDeps
    ++ fixtures.nixRuntimeDeps
    ++ [
      pkgs.curl
      pkgs.diffutils
      pkgs.findutils
      pkgs.iproute2
      pkgs.openssh
      pkgs.python3
      pkgs.zstd
      backendLeafTool
      backendRootTool
    ];

  gitOnlyDeps = [
    pkgs.git
    pkgs.grep
    pkgs.coreutils
  ];

  gitEnv = ''
    export HOME=/tmp
    export GIT_AUTHOR_NAME="VM Test"
    export GIT_AUTHOR_EMAIL="vm@example.com"
    export GIT_COMMITTER_NAME="VM Test"
    export GIT_COMMITTER_EMAIL="vm@example.com"
  '';

  setupNixStore = ''
    mount -o remount,rw /
    export HOME=/tmp
    ${fixtures.setupNixEnv}
  '';

  mockServers = builtins.readFile ./registry-validation/_mock-servers.bash;
in {
  registry-validation-stock-nix-backend-array = testing.mkVMTest {
    name = "apm-registry-validation-stock-nix-backend-array";
    rootfsDeps = validationDeps;
    memory = 2048;
    testScript =
      ''
        ${setupNixStore}
        ${fixtures.setupPreamble}
        SSH_KEYGEN="${pkgs.openssh}/bin/ssh-keygen"
        SSHD="${pkgs.openssh}/bin/sshd"
        BACKEND_ROOT_TOOL="${backendRootTool}"
        BACKEND_LEAF_TOOL="${backendLeafTool}"
      ''
      + mockServers
      + "\n"
      + builtins.readFile ./registry-validation/_stock-nix-backend-array.bash
      + "\nrun_stock_nix_backend_array\n";
  };

  registry-validation-origin-cdn-layout = testing.mkVMTest {
    name = "apm-registry-validation-origin-cdn-layout";
    rootfsDeps = validationDeps;
    memory = 2048;
    testScript =
      ''
        ${setupNixStore}
        ${fixtures.setupPreamble}
        SSH_KEYGEN="${pkgs.openssh}/bin/ssh-keygen"
        SSHD="${pkgs.openssh}/bin/sshd"
        BACKEND_ROOT_TOOL="${backendRootTool}"
        BACKEND_LEAF_TOOL="${backendLeafTool}"
      ''
      + mockServers
      + "\n"
      + builtins.readFile ./registry-validation/_origin-cdn-layout.bash
      + "\nrun_origin_cdn_layout\n";
  };

  registry-validation-stock-git-matrix = testing.mkVMTest {
    name = "apm-registry-validation-stock-git-matrix";
    rootfsDeps =
      gitOnlyDeps
      ++ [
        gitFloor
        pkgs.curl
        pkgs.iproute2
        pkgs.python3
      ];
    memory = 1024;
    testScript =
      ''
        ${gitEnv}
        GIT_FLOOR="${gitFloor}/bin/git"
        GIT_CURRENT="${pkgs.git}/bin/git"
      ''
      + builtins.readFile ./registry-validation/_stock-git-matrix.bash
      + "\nrun_stock_git_matrix\n";
  };

  registry-validation-pack-delta-perf = testing.mkVMTest {
    name = "apm-registry-validation-pack-delta-perf";
    rootfsDeps =
      gitOnlyDeps
      ++ [
        pkgs.findutils
        pkgs.zstd
      ];
    memory = 1024;
    testScript =
      gitEnv
      + builtins.readFile ./registry-validation/_pack-delta-perf.bash
      + "\nrun_pack_delta_perf\n";
  };
}
