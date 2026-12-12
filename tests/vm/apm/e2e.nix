# tests/vm/apm/e2e.nix -- End-to-end APR/APM lifecycle tests
#
# These tests exercise maintainer and consumer workflows with real Nix store
# paths, APR-published registry metadata, generated static caches, and APM
# install/upgrade/rollback commands. They intentionally avoid hand-written
# package TOML and fake cache database rows.
{
  testing,
  self,
  pkgs,
}: let
  fixtures = import ./fixtures.nix {
    pkgs = pkgs;
    aosPkg = self;
  };

  fixtureInterpreters = [pkgs.bash];
  interpreterClosure = builtins.genericClosure {
    startSet =
      map (package: {
        key = toString package;
        inherit package;
      })
      fixtureInterpreters;
    operator = entry:
      map (package: {
        key = toString package;
        inherit package;
      }) (entry.package.runtimeDeps or []);
  };
  interpreterPackages = pkgs.lib.listToAttrs (map (entry:
    pkgs.lib.nameValuePair entry.package.pname entry.package)
  interpreterClosure);

  # Published recipe closures include source archives larger than the guest's
  # tmpfs. Use the fixture disk for caches and downloaded NARs.
  setupPublicationStorage = ''
    mount -o remount,rw /
    mkdir -p /var/tmp/apm-e2e
    mount --bind /var/tmp/apm-e2e /tmp
  '';

  setupNixEnv =
    fixtures.setupNixEnv
    + ''
      mkdir -p /var/lib/profiles /nix/var/nix/gcroots/aos-profiles
      if ! ${pkgs.util-linux}/bin/mountpoint -q /nix/var/nix/gcroots/aos-profiles; then
        ${pkgs.util-linux}/bin/mount --bind \
          /var/lib/profiles /nix/var/nix/gcroots/aos-profiles
      fi
    '';

  publishInterpretersHelper = ''
    publish_fixture_interpreters() {
      local project="$1"
      local registry="$2"
      ${pkgs.lib.concatMapStringsSep "\n" (entry: ''
        publish_fixture_package "$project" ${pkgs.lib.escapeShellArg (toString entry.package)} --registry "$registry" || return
      '')
      interpreterClosure}
    }
  '';

  mkProfileTool = {
    pname,
    version,
    program,
    message,
    extraCommands ? "",
    extraRuntimeDeps ? [],
  }:
    fixtures.mkDummyPkg {
      inherit pname version program;
      runtimeDeps = fixtureInterpreters ++ extraRuntimeDeps;
      body = ''
        set -euo pipefail
        ${extraCommands}
        printf '%s\n' '${message}'
      '';
      extraScript = ''
        mkdir -p "$out/share/${program}"
        printf '%s\n' "${pname} ${version}" > "$out/share/${program}/version"
      '';
      extraAttrs = {
        platformSupport = {
          build = [{os = ["linux"];}];
          host = [{os = ["linux"];}];
          target = [];
          role = "public-package";
        };
        meta = {
          description = "End-to-end package lifecycle fixture (${pname})";
          license = "MIT";
          maintainers = ["e2e@example.invalid"];
        };
      };
    };

  e2eHelperV1 = mkProfileTool {
    pname = "e2e-helper";
    version = "1.0.0";
    program = "e2e-helper";
    message = "e2e-helper 1.0.0";
  };

  e2eHelperV2 = mkProfileTool {
    pname = "e2e-helper";
    version = "2.0.0";
    program = "e2e-helper";
    message = "e2e-helper 2.0.0";
  };

  e2eToolV1 = mkProfileTool {
    pname = "e2e-tool";
    version = "1.0.0";
    program = "e2e-tool";
    message = "e2e-tool 1.0.0";
    extraRuntimeDeps = [e2eHelperV1];
    extraCommands = ''
      ${e2eHelperV1}/bin/e2e-helper
    '';
  };

  e2eToolV2 = mkProfileTool {
    pname = "e2e-tool";
    version = "2.0.0";
    program = "e2e-tool";
    message = "e2e-tool 2.0.0";
    extraRuntimeDeps = [e2eHelperV2];
    extraCommands = ''
      ${e2eHelperV2}/bin/e2e-helper
    '';
  };

  fleetHelperV1 = mkProfileTool {
    pname = "fleet-helper";
    version = "1.0.0";
    program = "fleet-helper";
    message = "fleet-helper 1.0.0";
  };

  fleetHelperV2 = mkProfileTool {
    pname = "fleet-helper";
    version = "2.0.0";
    program = "fleet-helper";
    message = "fleet-helper 2.0.0";
  };

  fleetToolV1 = mkProfileTool {
    pname = "fleet-tool";
    version = "1.0.0";
    program = "fleet-tool";
    message = "fleet-tool 1.0.0";
    extraRuntimeDeps = [fleetHelperV1];
    extraCommands = ''
      ${fleetHelperV1}/bin/fleet-helper
    '';
  };

  fleetToolV2 = mkProfileTool {
    pname = "fleet-tool";
    version = "2.0.0";
    program = "fleet-tool";
    message = "fleet-tool 2.0.0";
    extraRuntimeDeps = [fleetHelperV2];
    extraCommands = ''
      ${fleetHelperV2}/bin/fleet-helper
    '';
  };

  mkSystemToplevel = {
    version,
    marker,
    serviceDescription,
  }:
    pkgs.mkDerivation {
      pname = "e2e-system-toplevel";
      inherit version;
      src = null;
      buildDeps = [
        pkgs.bash
        pkgs.coreutils
      ];
      phases = [
        {
          name = "build";
          script = ''
            mkdir -p "$out/etc/systemd/system" "$out/bin"
            printf '%s\n' '${version}' > "$out/etc/aos-release"
            cat > "$out/etc/systemd/system/e2e-system.service" << 'SERVICEEOF'
            [Unit]
            Description=${serviceDescription}

            [Service]
            Type=oneshot
            ExecStart=${pkgs.coreutils}/bin/true
            RemainAfterExit=yes

            [Install]
            WantedBy=multi-user.target
            SERVICEEOF
            cat > "$out/bin/e2e-system-version" << 'VERSIONEOF'
            #!${pkgs.bash}/bin/bash
            set -euo pipefail
            printf '%s\n' '${marker}'
            VERSIONEOF
            chmod +x "$out/bin/e2e-system-version"
          '';
        }
      ];
    };

  systemV1 = mkSystemToplevel {
    version = "2026.03";
    marker = "e2e system 2026.03";
    serviceDescription = "E2E system v1 service";
  };

  systemV2 = mkSystemToplevel {
    version = "2026.04";
    marker = "e2e system 2026.04";
    serviceDescription = "E2E system v2 service";
  };

  publicationFor = packages:
    import ../../fleet/_container-publication-project.nix {
      lib = pkgs.lib;
      inherit pkgs;
      packages = interpreterPackages // packages;
    };
  e2ePublicationV1 = publicationFor {
    e2e-helper = e2eHelperV1;
    e2e-tool = e2eToolV1;
  };
  e2ePublicationV2 = publicationFor {
    e2e-helper = e2eHelperV2;
    e2e-tool = e2eToolV2;
  };
  fleetPublicationV1 = publicationFor {
    fleet-helper = fleetHelperV1;
    fleet-tool = fleetToolV1;
  };
  fleetPublicationV2 = publicationFor {
    fleet-helper = fleetHelperV2;
    fleet-tool = fleetToolV2;
  };

  baseE2eDeps =
    fixtures.commonDeps
    ++ fixtures.nixRuntimeDeps
    ++ [
      pkgs.curl
      pkgs.findutils
      pkgs.iproute2
      pkgs.jq
      pkgs.python3
      pkgs.zstd
    ];

  workflowDeps =
    baseE2eDeps
    ++ [
      e2eHelperV1
      e2eHelperV2
      e2eToolV1
      e2eToolV2
      fleetHelperV1
      fleetHelperV2
      fleetToolV1
      fleetToolV2
      e2ePublicationV1.project
      e2ePublicationV2.project
      fleetPublicationV1.project
      fleetPublicationV2.project
    ];

  systemWorkflowDeps =
    baseE2eDeps
    ++ [
      systemV1
      systemV2
    ];

  e2eCommon = builtins.readFile ./_e2e/_common.bash;

  mkE2eTest = {
    name,
    rootfsDeps,
    exports,
    script,
    entrypoint,
  }:
    testing.mkVMTest {
      inherit name rootfsDeps;
      memory = 2048;
      testScript =
        ''
          ${setupPublicationStorage}
          ${fixtures.setupPreamble}
          ${setupNixEnv}
          ${publishInterpretersHelper}
          IP="${pkgs.iproute2}/sbin/ip"
          ${exports}
        ''
        + e2eCommon
        + "\n"
        + builtins.readFile script
        + "\n${entrypoint}\n";
    };
in {
  e2e-full-lifecycle = mkE2eTest {
    name = "e2e-full-lifecycle";
    rootfsDeps = workflowDeps;
    exports = ''
      E2E_TOOL_V1="${e2eToolV1}"
      E2E_TOOL_V2="${e2eToolV2}"
      E2E_HELPER_V1="${e2eHelperV1}"
      E2E_HELPER_V2="${e2eHelperV2}"
      E2E_PUBLICATION_V1="${e2ePublicationV1.project}"
      E2E_PUBLICATION_V2="${e2ePublicationV2.project}"
    '';
    script = ./_e2e/_full-lifecycle.bash;
    entrypoint = "run_e2e_full_lifecycle";
  };

  e2e-system-lifecycle = mkE2eTest {
    name = "e2e-system-lifecycle";
    rootfsDeps = systemWorkflowDeps;
    exports = ''
      SYSTEM_V1="${systemV1}"
      SYSTEM_V2="${systemV2}"
    '';
    script = ./_e2e/_system-lifecycle.bash;
    entrypoint = "run_e2e_system_lifecycle";
  };

  e2e-fleet-rolling-update = mkE2eTest {
    name = "e2e-fleet-rolling-update";
    rootfsDeps = workflowDeps;
    exports = ''
      FLEET_TOOL_V1="${fleetToolV1}"
      FLEET_TOOL_V2="${fleetToolV2}"
      FLEET_HELPER_V1="${fleetHelperV1}"
      FLEET_HELPER_V2="${fleetHelperV2}"
      FLEET_PUBLICATION_V1="${fleetPublicationV1.project}"
      FLEET_PUBLICATION_V2="${fleetPublicationV2.project}"
    '';
    script = ./_e2e/_fleet-rolling-update.bash;
    entrypoint = "run_e2e_fleet_rolling_update";
  };
}
