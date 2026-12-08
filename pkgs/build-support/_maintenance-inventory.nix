##! pkgs/build-support/_maintenance-inventory.nix — Pure package-maintenance census and inventory assembly.
{
  lib,
  stdenv,
  self,
  platformSupport,
  packageNames,
  discoveredPackageOwners,
}: let
  localMaintenanceRoots = [
    "ability-package-smoke"
    "aos-ability-boundary-observer"
    "ability-package-smoke-provider"
    "aos-ability-crucible"
    "aos"
    "aos-agent-rpc"
    "aos-boot-identity"
    "aos-ebpf-lsm-policy"
    "aos-ebpf-net-policy"
    "aos-hub"
    "aos-hub-authority"
    "aos-hub-cloudflare"
    "aos-hub-console-dist"
    "aos-hub-dialect-tests"
    "aos-hub-direct-guard-e2e"
    "aos-hub-e2e"
    "aos-hub-worker-dist"
    "aos-hub-worker-do-e2e"
    "aos-landlock"
    "aos-recovery"
    "aos-reapi-local"
    "aos-registry-server"
    "aos-credential-delivery-test"
    "aos-release-signer"
    "aos-secret-reference-test"
    "aos-selinux-run"
    "aos-service-root"
    "aos-system-image-e2e-fixture"
    "aos-test-agent"
    "aos-test-driver"
    "aos-systemd-var-policy"
    "aos-verity-root-guard"
    "aos-vm"
    "crucible"
    "crucible-controller"
    "crucible-fixtures"
    "crucible-fleet-store"
    "crucible-guest"
    "crucible-qemu-plugin"
    "crucible-qemu-trace-plugin"
    "desired-config-test"
    "desired-prune-test"
    "terrane"
    "terrane-edge-dist"
    "test-http-server"
    "test-static-cache-server"
    "upgrade-transition-fixture"
  ];

  frozenMaintenanceRoots = [
    "ant-bootstrap"
    "bazel-bootstrap"
    "classpath-0_93"
    "classpath-0_99"
    "ecj-bootstrap"
    "fastjar"
    "gcc-bootstrap"
    "openjdk-bootstrap"
    "rust-1_74"
  ];

  fallbackMaintenanceUnit = name: package: let
    rawVersion = package.version or package.name or "unknown";
    version =
      if builtins.isString rawVersion && rawVersion != ""
      then rawVersion
      else "unknown";
    local = builtins.elem name localMaintenanceRoots;
    frozen = builtins.elem name frozenMaintenanceRoots;
  in
    {
      unitId = name;
      family = name;
      stream = "manual";
      classification =
        if local
        then "local"
        else if frozen
        then "frozen"
        else "manual";
      package =
        if local
        then null
        else {
          currentVersion = version;
          versionProjection = {
            kind = "component-field";
            component = "main";
            field = "comparisonVersion";
          };
        };
      components =
        if local
        then {}
        else {
          main = {
            current = {
              upstreamId = version;
              comparisonVersion = version;
            };
            primary = null;
            advisors = [];
            releasePolicy = {
              strategy = "channel";
              versionScheme = "provider";
              seriesMajor = null;
              allowPrerelease = false;
              minimumAgeDays = 0;
            };
            sources = {};
          };
        };
      artifacts = {};
      owner = discoveredPackageOwners.${name} or "pkgs/default.nix";
      members = [name];
      platforms = [stdenv.hostPlatform.system];
      policy = {
        lifecycle =
          if frozen
          then "frozen"
          else "supported";
        riskFloor =
          if local
          then "low"
          else "high";
        repairScope = [];
      };
    }
    // lib.optionalAttrs (!local) {
      reason =
        if frozen
        then "Historical bootstrap input is intentionally pinned pending explicit bootstrap-chain review."
        else "No reviewed typed upstream contract is declared; updates require a maintainer-authored plan.";
    }
    // lib.optionalAttrs frozen {
      reviewAfter = "2027-01-01";
    };

  unmergedMaintenanceUnits =
    builtins.map (
      name: let
        package = self.${name};
        declared =
          if
            builtins.isAttrs package
            && package ? passthru.aos.maintenance
          then builtins.removeAttrs package.passthru.aos.maintenance ["schema"]
          else fallbackMaintenanceUnit name package;
        eligiblePlatforms = builtins.sort builtins.lessThan (builtins.filter (
            system:
              builtins.all (member: platformSupport.supportsTarget system member) declared.members
          )
          platformSupport.platforms);
      in
        declared // {platforms = eligiblePlatforms;}
    )
    packageNames;

  maintenanceUnitIndex =
    builtins.foldl' (
      units: unit: let
        existing = units.${unit.unitId} or null;
        comparable = value: builtins.removeAttrs value ["members" "platforms"];
        merged =
          if existing == null
          then unit
          else if comparable existing != comparable unit
          then throw "maintenance unit '${unit.unitId}' has conflicting member metadata"
          else
            existing
            // {
              members = builtins.sort builtins.lessThan (lib.unique (existing.members ++ unit.members));
              platforms = builtins.sort builtins.lessThan (lib.unique (existing.platforms ++ unit.platforms));
            };
      in
        units // {${unit.unitId} = merged;}
    ) {}
    unmergedMaintenanceUnits;

  maintenanceUnits = builtins.attrValues maintenanceUnitIndex;
in {
  schema = "aos.maintenance-inventory/v1";
  units = builtins.sort (left: right: left.unitId < right.unitId) maintenanceUnits;
}
