# Production-image sysroot-lock acceptance.
#
# A real image-backed AOS machine publishes its authenticated running
# toplevel and two ordinary package graphs from host-built store paths mounted
# read-only through 9p. The consumer then exercises blocking, selective and
# complete overrides, a compatible graph, and installed-package reporting.
{
  lib,
  mkSystem,
  pkgs,
  ...
}: let
  mkFixturePackage = import ./_fixture-package.nix {inherit lib pkgs;};
  mkFixture = {
    pname,
    version,
    message,
    description,
    maintainer,
    runtimeDeps ? [],
  }:
    mkFixturePackage {
      inherit pname version description maintainer runtimeDeps;
      script = ''
        mkdir -p "$out/bin"
        cat > "$out/bin/${pname}" <<'EOF'
        #!${pkgs.bash}/bin/bash
        ${lib.concatMapStringsSep "\n" (dependency: "test -e ${dependency}") runtimeDeps}
        printf '%s\n' '${message}'
        EOF
        chmod +x "$out/bin/${pname}"
      '';
    };

  sslV1 = mkFixture {
    pname = "lock-ssl";
    version = "1.0.0";
    message = "lock ssl 1";
    description = "System SSL fixture";
    maintainer = "platform@example.test";
  };
  compressionV1 = mkFixture {
    pname = "lock-compression";
    version = "1.0.0";
    message = "lock compression 1";
    description = "System compression fixture";
    maintainer = "platform@example.test";
  };
  sslV2 = mkFixture {
    pname = "lock-ssl";
    version = "2.0.0";
    message = "lock ssl 2";
    description = "Application SSL fixture";
    maintainer = "applications@example.test";
  };
  compressionV2 = mkFixture {
    pname = "lock-compression";
    version = "2.0.0";
    message = "lock compression 2";
    description = "Application compression fixture";
    maintainer = "applications@example.test";
  };
  divergentApp = mkFixture {
    pname = "lock-app";
    version = "2.0.0";
    message = "divergent lock app";
    description = "Divergent application";
    maintainer = "applications@example.test";
    runtimeDeps = [sslV2 compressionV2];
  };
  compatibleApp = mkFixture {
    pname = "lock-compatible";
    version = "1.0.0";
    message = "compatible lock app";
    description = "Compatible application";
    maintainer = "applications@example.test";
    runtimeDeps = [sslV1 compressionV1];
  };
  systemPublication = import ./_container-publication-project.nix {
    inherit lib pkgs;
    packages = {
      lock-ssl = sslV1;
      lock-compression = compressionV1;
    };
  };
  appsPublication = import ./_container-publication-project.nix {
    inherit lib pkgs;
    packages = {
      lock-ssl = sslV2;
      lock-compression = compressionV2;
      lock-app = divergentApp;
      lock-compatible = compatibleApp;
    };
  };

  targetSystem = mkSystem [
    ../../systems/server-verity.nix
    ../../systems/_server-test-packages.nix
    {
      aos.kernel.modules = ["9pnet_virtio" "9p"];
      environment.systemPackages = [
        sslV1
        compressionV1
      ];
    }
  ];
  fixtureClosureInfo = lib.build.closureInfo {inherit pkgs;} {
    rootPaths = [
      pkgs.aos.apm
      pkgs.aos.apr
      pkgs.gawk
      pkgs.git
      pkgs.jq
      pkgs.nix
      pkgs.sqlite
      sslV1
      compressionV1
      sslV2
      compressionV2
      divergentApp
      compatibleApp
      systemPublication.project
      appsPublication.project
    ];
    pname = "apm-sysroot-lock-fixture-closure-info";
  };
in {
  name = "apm-sysroot-lock";
  timeout = 1800;

  machines.target = {
    system = targetSystem;
    bootMode = "image";
    hostStoreMount = true;
    imageDiskMiB = 12288;
    varProvisioning = "repart";
    tpm = true;
  };

  testScript =
    # python
    ''
      APM = ${builtins.toJSON "${pkgs.aos.apm}/bin/apm"}
      APR = ${builtins.toJSON "${pkgs.aos.apr}/bin/apr"}
      AWK = ${builtins.toJSON "${pkgs.gawk}/bin/awk"}
      GIT = ${builtins.toJSON "${pkgs.git}/bin/git"}
      GIT_BIN = ${builtins.toJSON "${pkgs.git}/bin"}
      JQ = ${builtins.toJSON "${pkgs.jq}/bin/jq"}
      MOUNT = ${builtins.toJSON "${pkgs.util-linux}/bin/mount"}
      NIX_BIN = ${builtins.toJSON "${pkgs.nix}/bin"}
      NIX_STORE = ${builtins.toJSON "${pkgs.nix}/bin/nix-store"}
      SQLITE3 = ${builtins.toJSON "${pkgs.sqlite}/bin/sqlite3"}
      CLOSURE_INFO = ${builtins.toJSON "${fixtureClosureInfo}"}
      SSL_V1 = ${builtins.toJSON "${sslV1}"}
      COMPRESSION_V1 = ${builtins.toJSON "${compressionV1}"}
      SSL_V2 = ${builtins.toJSON "${sslV2}"}
      COMPRESSION_V2 = ${builtins.toJSON "${compressionV2}"}
      DIVERGENT_APP = ${builtins.toJSON "${divergentApp}"}
      COMPATIBLE_APP = ${builtins.toJSON "${compatibleApp}"}
      SYSTEM_PUBLICATION = ${builtins.toJSON "${systemPublication.project}"}
      APPS_PUBLICATION = ${builtins.toJSON "${appsPublication.project}"}
    ''
    + builtins.readFile ./_apm-sysroot-lock.py;
}
