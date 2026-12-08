# tests/vm/apm/_system-fixtures.nix — Mock toplevels, registries, and preambles
# shared by the APM system update lifecycle VM tests.
{
  apm,
  pkgs,
}: let
  fixtures = import ./fixtures.nix {
    pkgs = pkgs;
    aosPkg = apm;
  };
  inherit (fixtures) nixRuntimeDeps;

  testDeps =
    [
      apm
      pkgs.coreutils
      pkgs.jq
      pkgs.grep
      pkgs.git
    ]
    ++ nixRuntimeDeps;

  systemInstallWorkflowDeps =
    fixtures.commonDeps
    ++ nixRuntimeDeps
    ++ [
      pkgs.findutils
      pkgs.iproute2
      pkgs.jq
      pkgs.python3
      pkgs.zstd
      toplevelV1
    ];

  # --------------------------------------------------------------------------
  # Mock toplevels — real Nix derivations that simulate system toplevels
  # --------------------------------------------------------------------------

  mkMockToplevel = {
    pname,
    version,
    services ? {},
    etcFiles ? {},
    kernelPath ? null,
    drainScript ? null,
  }:
    pkgs.mkDerivation {
      pname = "mock-toplevel-${pname}";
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
            mkdir -p $out/etc/systemd/system
            mkdir -p $out/etc/systemd/system/multi-user.target.wants

            # Write systemd unit files
            ${builtins.concatStringsSep "\n" (
              builtins.attrValues (
                builtins.mapAttrs (
                  name: content: ''
                    cp ${builtins.toFile name content} $out/etc/systemd/system/${name}
                    ln -sfn ../../../etc/systemd/system/${name} \
                      $out/etc/systemd/system/multi-user.target.wants/${name}
                  ''
                )
                services
              )
            )}

            # Write etc files
            ${builtins.concatStringsSep "\n" (
              builtins.attrValues (
                builtins.mapAttrs (
                  path: content: ''
                    mkdir -p $out/etc/$(dirname ${path})
                    cp ${builtins.toFile (builtins.replaceStrings ["/"] ["-"] path) content} $out/etc/${path}
                  ''
                )
                etcFiles
              )
            )}

            ${
              if kernelPath != null
              then ''
                # Kernel symlink
                ln -sfn ${kernelPath} $out/kernel
              ''
              else ""
            }

            ${
              if drainScript != null
              then ''
                cp ${builtins.toFile "drain" drainScript} $out/drain
                chmod +x $out/drain
              ''
              else ""
            }
          '';
        }
      ];
    };

  # V1 toplevel: services A, B, C
  toplevelV1 = mkMockToplevel {
    pname = "server";
    version = "2026.03";
    services = {
      "service-a.service" = ''
        [Unit]
        Description=Service A v1

        [Service]
        Type=oneshot
        ExecStart=/bin/true
        RemainAfterExit=yes
      '';
      "service-b.service" = ''
        [Unit]
        Description=Service B

        [Service]
        Type=oneshot
        ExecStart=/bin/true
        RemainAfterExit=yes
      '';
      "service-c.service" = ''
        [Unit]
        Description=Service C

        [Service]
        Type=oneshot
        ExecStart=/bin/true
        RemainAfterExit=yes
      '';
    };
    etcFiles = {
      "test-config" = "v1";
    };
  };

  # V2 toplevel: services A (changed), B (unchanged), D (new); C removed
  toplevelV2 = mkMockToplevel {
    pname = "server";
    version = "2026.04";
    services = {
      "service-a.service" = ''
        [Unit]
        Description=Service A v2 (changed)

        [Service]
        Type=oneshot
        ExecStart=/bin/true
        RemainAfterExit=yes
        Environment=VERSION=2
      '';
      "service-b.service" = ''
        [Unit]
        Description=Service B

        [Service]
        Type=oneshot
        ExecStart=/bin/true
        RemainAfterExit=yes
      '';
      "service-d.service" = ''
        [Unit]
        Description=Service D (new)

        [Service]
        Type=oneshot
        ExecStart=/bin/true
        RemainAfterExit=yes
      '';
    };
    etcFiles = {
      "test-config" = "v2";
    };
  };

  # V3 toplevel: minor update
  toplevelV3 = mkMockToplevel {
    pname = "server";
    version = "2026.05";
    services = {
      "service-a.service" = ''
        [Unit]
        Description=Service A v3

        [Service]
        Type=oneshot
        ExecStart=/bin/true
        RemainAfterExit=yes
        Environment=VERSION=3
      '';
    };
    etcFiles = {
      "test-config" = "v3";
    };
  };

  # Helper: store path hash (first 32 chars of basename)
  hashOf = path:
    builtins.substring 0 32 (builtins.baseNameOf (builtins.toString path));

  # --------------------------------------------------------------------------
  # Mock registry with multiple sysroot versions
  # --------------------------------------------------------------------------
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

  # Registry with v1 + explicit package X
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

  # Preamble for headless system tests.
  # These tests use rootfsDeps mode, where the test script is PID 1 and the
  # stage-2 aos-nix-db.service never runs. The headless rootfs still ships
  # /usr/lib/aos/nix-registration, so load that stream explicitly after setting up Nix's
  # runtime library path.
  nixLibPath = builtins.concatStringsSep ":" (map (p: "${p}/lib") [
    pkgs.nix
    pkgs.brotli
    pkgs.curl
    pkgs.openssl
    pkgs.sqlite
    pkgs.boost
    pkgs.editline
    pkgs.libsodium
    pkgs.libarchive
    pkgs.gc
    pkgs.lowdown
    pkgs.bzip2
    pkgs.zlib
  ]);

  mkSystemPreamble = {
    registryPath,
    stateJson ? null,
  }: ''
    export HOME=/tmp/home
    export LD_LIBRARY_PATH="${nixLibPath}''${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
    mkdir -p $HOME/.config/apm/registries.d
    mkdir -p $HOME/.local/share/apm/registries
    mkdir -p $HOME/.local/share/apm/remote
    mkdir -p $HOME/.cache/apm
    mkdir -p /var/lib/profiles/system
    mkdir -p /var/lib/apm/remote
    mkdir -p /var/lib/apm/registries
    mkdir -p /etc/apm/registries.d

    cp -r ${registryPath} /var/lib/apm/registries/test
    chmod -R u+w /var/lib/apm/registries/test

    cat > /etc/apm/registries.d/test.toml << 'CFGEOF'
    [registry]
    name = "test"
    url = "file:///var/lib/apm/registries/test"
    priority = 500
    enabled = true

    [registry.signing]
    required = false
    CFGEOF

    ln -sfn /var/lib/apm/registries/test /var/lib/apm/remote/test
    ln -sfn /var/lib/apm/registries/test $HOME/.local/share/apm/remote/test

    ${
      if stateJson != null
      then ''
        cp ${builtins.toFile "state.json" (builtins.unsafeDiscardStringContext stateJson)} /var/lib/profiles/system/state.json
      ''
      else ""
    }

    # Headless rootfsDeps tests do not boot stage-2 systemd, so seed the
    # Nix DB from the same registration stream full images load at boot.
    export NIX_REMOTE=""
    nix-store --init || true
    nix-store --load-db < /usr/lib/aos/nix-registration
    mkdir -p /var/lib/profiles /nix/var/nix/gcroots/aos-profiles
    if ! ${pkgs.util-linux}/bin/mountpoint -q /nix/var/nix/gcroots/aos-profiles; then
      ${pkgs.util-linux}/bin/mount --bind \
        /var/lib/profiles /nix/var/nix/gcroots/aos-profiles
    fi
  '';

  setupRealSystemInstallWorkflow =
    ''
      ${fixtures.setupPreamble}
      NIX_LIB_PATH="${nixLibPath}"
      UTIL_LINUX_PKG="${pkgs.util-linux}"
      IPROUTE2_PKG="${pkgs.iproute2}"
      TOPLEVEL_STORE="${toplevelV1}"
    ''
    + builtins.readFile ./_system-install-workflow.sh;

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
    testDeps
    systemInstallWorkflowDeps
    toplevelV1
    toplevelV2
    toplevelV3
    registryV1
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
}
