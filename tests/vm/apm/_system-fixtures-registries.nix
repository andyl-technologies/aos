# tests/vm/apm/_system-fixtures-registries.nix — Mock Git registries and
# generation state fixtures for the APM system update lifecycle VM tests.
{
  pkgs,
  toplevelV1,
  toplevelV2,
  toplevelV3,
}: let
  # Store path hash (first 32 chars of basename).
  hashOf = path:
    builtins.substring 0 32 (builtins.baseNameOf (builtins.toString path));

  # Mock Git registry carrying one or more package/sysroot descriptors.
  mkSystemRegistry = {packages}:
    pkgs.mkDerivation {
      pname = "mock-registry-system";
      version = "0";
      src = null;
      buildDeps = [
        pkgs.coreutils
        pkgs.git
      ];
      phases = [
        {
          name = "build";
          script = ''
            mkdir -p $out/packages
            ${builtins.concatStringsSep "\n" (
              builtins.map (
                pkg: let
                  letter = builtins.substring 0 1 pkg.name;
                in ''
                  mkdir -p $out/packages/${letter}
                  cat > $out/packages/${letter}/${pkg.name}.toml << 'PKGEOF'
                  [package]
                  name = "${pkg.name}"
                  description = "mock ${pkg.name}"
                  license = "MIT"
                  maintainer = "test"
                  ${
                    if pkg.sysroot or false
                    then "sysroot = true"
                    else ""
                  }

                  [[versions]]
                  version = "${pkg.version}"

                  [versions.platforms.x86_64-linux]
                  store_path = "${pkg.storePath}"
                  nar_hash = "sha256:0000000000000000000000000000000000000000000000000000"
                  nar_size = 1024
                  closure_size = 2048
                  source_drv = ""
                  source_nar_hash = ""
                  references = [${builtins.concatStringsSep ", " (builtins.map (r: "\"${r}\"") (pkg.references or []))}]
                  PKGEOF
                ''
              )
              packages
            )}

            cd $out
            git init
            git add .
            git -c user.name=test -c user.email=test@test commit -m "init" --allow-empty
          '';
        }
      ];
    };

  # Registry with v1 sysroot
  registryV1 = mkSystemRegistry {
    packages = [
      {
        name = "server";
        version = "2026.03";
        storePath = builtins.toString toplevelV1;
        sysroot = true;
        references = [];
      }
    ];
  };

  # Registry with v2 sysroot (for upgrade tests)
  registryV2 = mkSystemRegistry {
    packages = [
      {
        name = "server";
        version = "2026.04";
        storePath = builtins.toString toplevelV2;
        sysroot = true;
        references = [];
      }
    ];
  };

  # Registry with v3 sysroot (for rollback-to-generation tests)
  registryV3 = mkSystemRegistry {
    packages = [
      {
        name = "server";
        version = "2026.05";
        storePath = builtins.toString toplevelV3;
        sysroot = true;
        references = [];
      }
    ];
  };

  # Registry with v2 sysroot referencing v1 + explicit package X
  registryWithPkgX = mkSystemRegistry {
    packages = [
      {
        name = "server";
        version = "2026.04";
        storePath = builtins.toString toplevelV2;
        sysroot = true;
        references = [(hashOf toplevelV1)];
      }
      {
        name = "pkg-x";
        version = "1.0.0";
        storePath = builtins.toString toplevelV1;
        references = [];
      }
    ];
  };

  # State with v1 installed
  stateV1 = builtins.toJSON {
    current = 1;
    next = 2;
    generations = [
      {
        number = 1;
        toplevel = builtins.toString toplevelV1;
        version = "2026.03";
        package_name = "server";
        registry = "test";
        created_at = "2026-03-01T00:00:00Z";
        kernel_path = null;
      }
    ];
  };

  # State with v1 and v2 installed
  stateV1V2 = builtins.toJSON {
    current = 2;
    next = 3;
    generations = [
      {
        number = 1;
        toplevel = builtins.toString toplevelV1;
        version = "2026.03";
        package_name = "server";
        registry = "test";
        created_at = "2026-03-01T00:00:00Z";
        kernel_path = null;
      }
      {
        number = 2;
        toplevel = builtins.toString toplevelV2;
        version = "2026.04";
        package_name = "server";
        registry = "test";
        created_at = "2026-04-01T00:00:00Z";
        kernel_path = null;
      }
    ];
  };

  # State with v1, v2, v3 installed
  stateV1V2V3 = builtins.toJSON {
    current = 3;
    next = 4;
    generations = [
      {
        number = 1;
        toplevel = builtins.toString toplevelV1;
        version = "2026.03";
        package_name = "server";
        registry = "test";
        created_at = "2026-03-01T00:00:00Z";
        kernel_path = null;
      }
      {
        number = 2;
        toplevel = builtins.toString toplevelV2;
        version = "2026.04";
        package_name = "server";
        registry = "test";
        created_at = "2026-04-01T00:00:00Z";
        kernel_path = null;
      }
      {
        number = 3;
        toplevel = builtins.toString toplevelV3;
        version = "2026.05";
        package_name = "server";
        registry = "test";
        created_at = "2026-05-01T00:00:00Z";
        kernel_path = null;
      }
    ];
  };

  # Named state file derivations for rootfsDeps inclusion
  stateV1File = builtins.toFile "state.json" (builtins.unsafeDiscardStringContext stateV1);
  stateV1V2File = builtins.toFile "state.json" (builtins.unsafeDiscardStringContext stateV1V2);
  stateV1V2V3File = builtins.toFile "state.json" (builtins.unsafeDiscardStringContext stateV1V2V3);
in {
  inherit
    registryV1
    registryV2
    registryV3
    registryWithPkgX
    stateV1
    stateV1V2
    stateV1V2V3
    stateV1File
    stateV1V2File
    stateV1V2V3File
    ;
}
