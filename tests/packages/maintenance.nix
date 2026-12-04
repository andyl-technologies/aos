##! Pure checks for package-maintenance metadata and derivation isolation.
{
  pkgs,
  lib,
}: let
  canarySpec = {
    schema = "aos.package-update/v1";
    unitId = "maintenance-fixture-1";
    family = "maintenance-fixture";
    stream = "1";
    owner = "pkgs/test/maintenance-fixture.nix";
    classification = "automatic";
    package = {
      currentVersion = "1.2.3";
      versionProjection = {
        kind = "component-field";
        component = "main";
        field = "comparisonVersion";
      };
    };
    components.main = {
      current = {
        upstreamId = "v1.2.3";
        comparisonVersion = "1.2.3";
      };
      discovery = {
        primary = {
          provider = "github-tags";
          repository = "andyl-technologies/maintenance-fixture";
          tagPrefix = "v";
        };
        advisors.repology.project = "maintenance-fixture";
      };
      releasePolicy = {
        strategy = "latest-in-series";
        versionScheme = "semver";
        series.major = 1;
      };
      sources.source = {
        fetcher = "fetchurl";
        urlTemplates = [
          {
            scheme = "https";
            authority = "example.invalid";
            path = [
              {
                parts = [
                  {literal = "maintenance-fixture-";}
                  {
                    componentField = {
                      component = "main";
                      field = "comparisonVersion";
                    };
                  }
                  {literal = ".tar.xz";}
                ];
              }
            ];
          }
        ];
        hash = "sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        hashMode = "flat";
        allowedRedirectHosts = ["example.invalid"];
      };
    };
    artifacts.goModules = {
      inputs = [
        {
          kind = "source";
          component = "main";
          slot = "source";
        }
      ];
      hash = "sha256-BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=";
      materializer = {
        kind = "go-modules";
        sourceRoot = ".";
        moduleRoots = ["."];
        builder = "fetchGoModules/v1";
      };
    };
    policy = {
      lifecycle = "supported";
      riskFloor = "low";
    };
  };
  upstream = pkgs.mkUpstream canarySpec;
  fixtureArtifact =
    upstream.components.main.sources.source
    // {
      passthru.aos.fixedOutput =
        upstream.components.main.sources.source.passthru.aos.fixedOutput
        // {
          kind = "go-modules";
        };
    };
  phases = [
    {
      name = "install";
      script = ''
        mkdir -p "$out"
      '';
    }
  ];
  baseline = pkgs.mkDerivation {
    pname = "maintenance-derivation-identity-fixture";
    version = upstream.version;
    src = null;
    inherit phases;
  };
  annotated = pkgs.mkDerivation {
    pname = "maintenance-derivation-identity-fixture";
    version = upstream.version;
    src = null;
    inherit phases;
    update = upstream.forPackage {
      member = "maintenance-fixture";
      artifacts.goModules = fixtureArtifact;
    };
  };
  invalidContract = builtins.tryEval (
    (pkgs.mkUpstream (canarySpec // {unknownField = true;})).version
  );
  verifiedUpstream = pkgs.mkUpstream (
    lib.recursiveUpdate canarySpec {
      components.main.sources.source.verification = {
        kind = "detached-sshsig";
        signatureUrlTemplates = [
          {
            scheme = "https";
            authority = "example.invalid";
            path = [
              {
                parts = [
                  {literal = "maintenance-fixture-";}
                  {
                    componentField = {
                      component = "main";
                      field = "comparisonVersion";
                    };
                  }
                  {literal = ".tar.xz.sshsig";}
                ];
              }
            ];
          }
        ];
        namespace = "file";
        trustedKeys = ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKey0123456789"];
      };
    }
  );
  invalidVerification = builtins.tryEval (
    builtins.toJSON (
      (pkgs.mkUpstream (
        lib.recursiveUpdate canarySpec {
          components.main.sources.source.verification = {
            kind = "detached-sshsig";
            signatureUrlTemplates = [];
            namespace = "file";
            trustedKeys = [];
          };
        }
      ))
      .forPackage {
        member = "maintenance-fixture";
        artifacts.goModules = fixtureArtifact;
      }
    )
  );
  securedUpstream = pkgs.mkUpstream (
    lib.recursiveUpdate canarySpec {
      components.main.security = {
        identities = [
          {
            kind = "cpe";
            part = "a";
            vendor = "example";
            product = "maintenance_fixture";
          }
          {
            kind = "purl";
            value = "pkg:generic/maintenance-fixture";
          }
        ];
        advisorySources = ["kev" "nvd" "osv"];
        dependencyCoverage = {
          state = "complete";
          basis = "Single upstream C library with no vendored subcomponents.";
        };
      };
    }
  );
  securedAnnotated = pkgs.mkDerivation {
    pname = "maintenance-derivation-identity-fixture";
    version = securedUpstream.version;
    src = null;
    inherit phases;
    update = securedUpstream.forPackage {
      member = "maintenance-fixture";
      artifacts.goModules = fixtureArtifact;
    };
  };
  invalidSecurityWildcardCpe = builtins.tryEval (
    builtins.toJSON (
      (pkgs.mkUpstream (
        lib.recursiveUpdate canarySpec {
          components.main.security = {
            identities = [
              {
                kind = "cpe";
                part = "a";
                vendor = "*";
                product = "maintenance_fixture";
              }
            ];
          };
        }
      ))
      .forPackage {
        member = "maintenance-fixture";
        artifacts.goModules = fixtureArtifact;
      }
    )
  );
  invalidSecurityUnsorted = builtins.tryEval (
    builtins.toJSON (
      (pkgs.mkUpstream (
        lib.recursiveUpdate canarySpec {
          components.main.security = {
            identities = [
              {
                kind = "purl";
                value = "pkg:generic/maintenance-fixture";
              }
              {
                kind = "cpe";
                part = "a";
                vendor = "example";
                product = "maintenance_fixture";
              }
            ];
          };
        }
      ))
      .forPackage {
        member = "maintenance-fixture";
        artifacts.goModules = fixtureArtifact;
      }
    )
  );
  inventoryJson = builtins.toJSON pkgs.maintenanceInventory;
  zlibUnit = builtins.head (
    builtins.filter (unit: unit.unitId == "zlib-1") pkgs.maintenanceInventory.units
  );
in
  assert !invalidContract.success;
  assert !invalidVerification.success;
  assert !invalidSecurityWildcardCpe.success;
  assert !invalidSecurityUnsorted.success;
  assert baseline.drvPath == securedAnnotated.drvPath;
  assert builtins.length securedAnnotated.passthru.aos.maintenance.components.main.security.identities == 2;
  assert securedAnnotated.passthru.aos.maintenance.components.main.security.advisorySources == ["kev" "nvd" "osv"];
  assert securedAnnotated.passthru.aos.maintenance.components.main.security.dependencyCoverage.state == "complete";
  assert verifiedUpstream.version == "1.2.3";
  assert (verifiedUpstream.forPackage {
    member = "maintenance-fixture";
    artifacts.goModules = fixtureArtifact;
  })
  .components
  .main
  .sources
  .source
  .verification
  .kind
  == "detached-sshsig";
  assert baseline.drvPath == annotated.drvPath;
  assert !(builtins.hasAttr "update" annotated);
  assert annotated.passthru.aos.maintenance.unitId == "maintenance-fixture-1";
  assert annotated.passthru.aos.maintenance.artifacts.goModules.derivation == upstream.components.main.sources.source.drvPath;
  assert !((pkgs.bazel.passthru.aos or {}) ? maintenance);
  assert upstream.version == "1.2.3";
  assert upstream.artifacts.goModules.hash == "sha256-BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=";
  assert upstream.components.main.sources.source.passthru.aos.fixedOutput.kind == "url";
  assert builtins.head upstream.components.main.sources.source.urls == "https://example.invalid/maintenance-fixture-1.2.3.tar.xz";
  assert inventoryJson != "";
  assert builtins.all (
    name:
      builtins.any (unit: builtins.elem name unit.members) pkgs.maintenanceInventory.units
  )
  pkgs.packageNames;
  assert zlibUnit.members == ["zlib"];
  assert zlibUnit.platforms == builtins.sort builtins.lessThan pkgs.platformSupport.platforms;
    lib.throwIfNot
    (builtins.head pkgs.zlib.src.urls == "https://zlib.net/zlib-${zlibUnit.package.currentVersion}.tar.xz")
    "zlib derivation source diverged from its maintenance metadata"
    (pkgs.mkDerivation {
      pname = "package-maintenance-contract-check";
      version = "0";
      src = null;
      phases = [
        {
          name = "check";
          script = ''
            mkdir -p "$out"
            echo PASS > "$out/result"
          '';
        }
      ];
    })
