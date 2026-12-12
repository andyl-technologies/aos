# tests/vm/apm/multi_registry.nix -- Multi-registry priority, cross-containment, mirror
#
# Three headless VM tests exercising multi-registry scenarios:
#   multi-registry-priority          -- higher priority registry wins end-to-end
#   multi-registry-cross-containment -- deps shared across registries
#   multi-registry-mirror            -- registry mirroring
{
  testing,
  self,
  pkgs,
}: let
  fixtures = import ./fixtures.nix {
    inherit pkgs;
    aosPkg = self;
  };
  setupPublicationStorage = ''
    mount -o remount,rw /
    mkdir -p /var/tmp/multi-registry
    mount --bind /var/tmp/multi-registry /tmp
  '';
  fixturePlatformSupport = {
    build = [{os = ["linux"];}];
    host = [{os = ["linux"];}];
    target = [];
    role = "public-package";
  };
  mkOriginTool = {
    pname,
    version ? "1.0.0",
    origin,
    description,
  }:
    fixtures.mkDummyPkg {
      inherit pname version;
      shebang = "#!/bin/sh";
      body = "printf '${pname} ${version} from ${origin}\\n'";
      extraScript = ''
        mkdir -p "$out/share/${pname}"
        printf '${pname} ${version} from ${origin}\n' \
          > "$out/share/${pname}/origin.txt"
      '';
      extraAttrs = {
        platformSupport = fixturePlatformSupport;
        meta = {
          inherit description;
          license = "MIT";
          maintainers = ["priority@example.invalid"];
        };
      };
    };

  priorityLowTool = mkOriginTool {
    pname = "priority-tool";
    version = "9.0.0";
    origin = "low-priority";
    description = "Priority-selected package from low-priority";
  };
  priorityHighTool = mkOriginTool {
    pname = "priority-tool";
    version = "2.0.0";
    origin = "high-priority";
    description = "Priority-selected package from high-priority";
  };
  priorityHighUpgradeTool = mkOriginTool {
    pname = "priority-tool";
    version = "2.1.0";
    origin = "high-priority";
    description = "Priority-selected package from high-priority";
  };
  sameVersionLowTool = mkOriginTool {
    pname = "same-version-tool";
    origin = "low-priority";
    description = "Same-version package from low-priority";
  };
  sameVersionHighTool = mkOriginTool {
    pname = "same-version-tool";
    origin = "high-priority";
    description = "Same-version package from high-priority";
  };
  switchLowTool = mkOriginTool {
    pname = "switch-tool";
    origin = "low-priority";
    description = "Registry-switch package from low-priority";
  };
  switchHighTool = mkOriginTool {
    pname = "switch-tool";
    origin = "high-priority";
    description = "Registry-switch package from high-priority";
  };
  priorityLowClient = fixtures.mkDummyPkg {
    pname = "priority-client";
    version = "1.0.0";
    shebang = "#!/bin/sh";
    body = ''"$(dirname "$0")/priority-tool"'';
    runtimeDeps = [priorityLowTool];
    extraScript = ''
      mkdir -p "$out/share/priority-client"
      printf '%s\n' "${priorityLowTool}" \
        > "$out/share/priority-client/runtime-dep.txt"
    '';
    extraAttrs = {
      platformSupport = fixturePlatformSupport;
      meta = {
        description = "Client package depending on low-priority priority-tool";
        license = "MIT";
        maintainers = ["priority@example.invalid"];
      };
    };
  };

  publicationFor = packages:
    import ../../fleet/_container-publication-project.nix {
      lib = pkgs.lib;
      inherit pkgs packages;
    };
  lowPriorityPublication = publicationFor {
    priority-tool = priorityLowTool;
    priority-client = priorityLowClient;
    same-version-tool = sameVersionLowTool;
    switch-tool = switchLowTool;
  };
  highPriorityPublication = publicationFor {
    priority-tool = priorityHighTool;
    same-version-tool = sameVersionHighTool;
    switch-tool = switchHighTool;
  };
  highUpgradePublication = publicationFor {
    priority-tool = priorityHighUpgradeTool;
  };

  serverDeps = [
    self
    pkgs.curl
    pkgs.coreutils
    pkgs.socat
    pkgs.jq
    pkgs.sqlite
    pkgs.iproute2
    pkgs.grep
  ];
  realPriorityDeps =
    fixtures.commonDeps
    ++ fixtures.nixRuntimeDeps
    ++ [
      pkgs.findutils
      pkgs.iproute2
      pkgs.jq
      pkgs.python3
      pkgs.zstd
      priorityLowTool
      priorityHighTool
      priorityHighUpgradeTool
      priorityLowClient
      sameVersionLowTool
      sameVersionHighTool
      switchLowTool
      switchHighTool
      lowPriorityPublication.project
      highPriorityPublication.project
      highUpgradePublication.project
    ];

  toolExports = ''
    IP="${pkgs.iproute2}/sbin/ip"
    SQLITE="${pkgs.sqlite}/bin/sqlite3"
    SOCAT="${pkgs.socat}/bin/socat"
    JQ="${pkgs.jq}/bin/jq"
    CURL="${pkgs.curl}/bin/curl"
    GREP="${pkgs.grep}/bin/grep"
    AOS="${self}/bin/aos"
  '';
  multiRegistryCommon = builtins.readFile ./multi-registry/_common.bash;
in {
  multi-registry-priority = testing.mkVMTest {
    name = "multi-registry-priority";
    rootfsDeps = realPriorityDeps;
    memory = 2048;
    headlessVcpuCount = 4;
    testScript =
      ''
        ${setupPublicationStorage}
        ${fixtures.setupPreamble}
        ${fixtures.setupNixEnv}
        ${toolExports}
        LOW_PRIORITY_PROJECT="${lowPriorityPublication.project}"
        HIGH_PRIORITY_PROJECT="${highPriorityPublication.project}"
        HIGH_UPGRADE_PROJECT="${highUpgradePublication.project}"
        PRIORITY_LOW_TOOL="${priorityLowTool}"
        PRIORITY_HIGH_TOOL="${priorityHighTool}"
        PRIORITY_HIGH_UPGRADE_TOOL="${priorityHighUpgradeTool}"
        PRIORITY_LOW_CLIENT="${priorityLowClient}"
        SAME_VERSION_LOW_TOOL="${sameVersionLowTool}"
        SAME_VERSION_HIGH_TOOL="${sameVersionHighTool}"
        SWITCH_LOW_TOOL="${switchLowTool}"
        SWITCH_HIGH_TOOL="${switchHighTool}"
      ''
      + builtins.readFile ./multi-registry/_priority-helpers.bash
      + "\n"
      + builtins.readFile ./multi-registry/_priority/_setup-and-discovery.bash
      + "\n"
      + builtins.readFile ./multi-registry/_priority/_duplicate-install-and-hold.bash
      + "\n"
      + builtins.readFile ./multi-registry/_priority/_duplicate-upgrade-and-remove.bash
      + "\n"
      + builtins.readFile ./multi-registry/_priority/_high-priority-and-switch.bash
      + "\n"
      + builtins.readFile ./multi-registry/_priority/_low-priority-and-policy.bash
      + ''

        run_priority_setup_and_discovery
        run_priority_duplicate_install_and_hold
        run_priority_duplicate_upgrade_and_remove
        run_priority_high_and_switch
        run_priority_low_and_policy
      '';
  };

  multi-registry-cross-containment = testing.mkVMTest {
    name = "multi-registry-cross-containment";
    rootfsDeps = serverDeps;
    memory = 1024;
    testScript =
      toolExports
      + multiRegistryCommon
      + "\n"
      + builtins.readFile ./multi-registry/_cross-containment.bash
      + "\nrun_multi_registry_cross_containment\n";
  };

  multi-registry-mirror = testing.mkVMTest {
    name = "multi-registry-mirror";
    rootfsDeps = serverDeps;
    memory = 1024;
    testScript =
      toolExports
      + multiRegistryCommon
      + "\n"
      + builtins.readFile ./multi-registry/_mirror.bash
      + "\nrun_multi_registry_mirror\n";
  };
}
