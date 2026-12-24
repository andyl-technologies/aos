{
  description = "ANDYL OS — immutable, minimal Linux distribution built from source";

  inputs = {};

  # Dedicated public Nix key from the testing authority inventory. An empty
  # or unavailable production testing cache may fall back to source builds.
  nixConfig = {
    extra-substituters = ["https://cdn.aos.andyl.org/andyl/experimental/"];
    extra-trusted-public-keys = [
      "andyl-experimental-nix-cache-v1:1eydap438KfoN+1wAumCXOewnzzg2Cc5mq9WwEb9z/I="
    ];
    fallback = true;
  };

  outputs = _: let
    systems = [
      "x86_64-linux"
      "aarch64-linux"
    ];

    genAttrs = names: f:
      builtins.listToAttrs (
        map (n: {
          name = n;
          value = f n;
        })
        names
      );

    flattenAttrPairs = prefix: attrs:
      builtins.concatMap (
        name: let
          value = attrs.${name};
          prefixedName = "${prefix}-${name}";
        in
          if builtins.isAttrs value && !(value ? type && value.type == "derivation")
          then flattenAttrPairs prefixedName value
          else [
            {
              name = prefixedName;
              inherit value;
            }
          ]
      ) (builtins.attrNames attrs);

    flattenAttrs = prefix: attrs:
      builtins.listToAttrs (flattenAttrPairs prefix attrs);

    # Every Nix builder for AOS outputs runs on this system. The bootstrap
    # seed is an i386 executable, so a native aarch64-linux evaluation would
    # schedule it on an aarch64-linux builder that cannot run it. Releases,
    # containers, and every per-system flake output therefore build
    # aarch64-linux from this coordinator as a cross package set, and
    # downstream store paths match the published ones.
    coordinatorSystem = "x86_64-linux";

    # Arguments to ./default.nix for the package set whose outputs run on
    # `system`. Extra arguments are merged in by callers.
    aosArgsFor = system:
      if system == coordinatorSystem
      then {inherit system;}
      else {
        system = coordinatorSystem;
        crossSystem = system;
      };

    aosBySystem = genAttrs systems (system: import ./. (aosArgsFor system));

    aosFor = system:
      aosBySystem.${system} or (import ./. (aosArgsFor system));

    coordinatorOnly = system: attrs:
      if system == coordinatorSystem
      then attrs
      else {};

    qualificationExecutorPackages = system: aos:
      {
        qualification-executor = aos.releaseQualificationExecutor;
        "qualification-executor-${system}" = aos.releaseQualificationExecutor;
      }
      // (
        if system == "x86_64-linux"
        then
          builtins.listToAttrs (map (target: {
              name = "qualification-executor-${target}";
              value = (aosFor target).releaseQualificationExecutor;
            }) [
              "aarch64-linux"
              "x86_64-darwin"
              "aarch64-darwin"
            ])
        else {}
      );

    coordinatedContainer = variant: name: _: let
      # The bootstrap ladder starts on x86_64 and performs its reviewed
      # x86_64→aarch64 transition at gcc4_8_cross. Post-cross target tools run
      # through the build host's configured QEMU binfmt handler while Nix keeps
      # scheduling the derivations on x86_64.
      coordinator = aosFor coordinatorSystem;
      # The release contract and package inventory share this platform list.
      # Deferred platforms are omitted for every named container.
      deferredPlatforms = import ./qualification/deferred-platforms.nix;
      released = system: !(builtins.elem system deferredPlatforms);
      platformBuilds =
        coordinator.lib.optional (released "x86_64-linux")
        coordinator.systems.${variant}.build.containers.${name}
        ++ coordinator.lib.optional (released "aarch64-linux")
        (aosFor "aarch64-linux").systems.${variant}.build.containers.${name};
      releaseTargets = [
        {
          system = "aarch64-linux";
          architecture = "arm64";
        }
        {
          system = "x86_64-linux";
          architecture = "amd64";
        }
      ];
      qualificationCheck = args:
        import ./tests/containers/production-multi-platform.nix args;
    in
      coordinator.pkgs.mkOciMultiPlatformContainer {
        inherit platformBuilds releaseTargets qualificationCheck deferredPlatforms;
        inherit name;
      };

    # The script runs on `system`; the toolchain sets it embeds cover every
    # system, so either copy checks both platforms.
    toolchainCacheCheck = system: let
      aosPkgs = (aosFor system).pkgs;
    in
      import ./tools/toolchain-cache-check {
        pkgs = aosPkgs;
        inherit (aosPkgs) lib;
        toolchainSets = genAttrs systems (target: (aosFor target).downstreamLib.toolchains);
      };

    productionContainer = coordinatedContainer "server" "aos";
    experimentalContainer = coordinatedContainer "aos-experimental" "aos";

    # Flatten systems into flake packages:
    #   server-image-raw, server-image-qcow2, edge-image-raw, etc.
    # Auto-enumerates both system names and image formats.
    systemPackages = aos: let
      sysNames = builtins.attrNames aos.systems;

      # A variant that defers signing to the release finalizer has no final
      # image in Nix at all: `build.image` and `imageArtifacts` stay undefined
      # and the unsigned assembly is the only buildable output. Signed disks
      # for those variants come from `aos maintain release step finalize-image`.
      externallyFinalized = name: assembly: {
        "${name}-unsigned-image-assembly" = assembly;
      };

      selfContained = name: let
        formats = builtins.attrNames aos.systems.${name}.build.image;
        artifacts = aos.systems.${name}.config.system.build.imageArtifacts;
        artifactFormats = builtins.attrNames artifacts;
      in
        builtins.listToAttrs (
          map (fmt: {
            name = "${name}-image-${fmt}";
            value = aos.systems.${name}.build.image.${fmt};
          })
          formats
        )
        // builtins.listToAttrs (
          builtins.concatMap (
            fmt:
              map (kind: {
                name = "${name}-image-${fmt}-${kind}";
                value = artifacts.${fmt}.${kind};
              }) ["disk" "info"]
          )
          artifactFormats
        );

      forSystem = name: let
        assembly = aos.systems.${name}.build.unsignedImageAssembly;
      in
        if assembly == null
        then selfContained name
        else externallyFinalized name assembly;
    in
      builtins.foldl' (acc: name: acc // forSystem name) {} sysNames;

    # Expose every individual aos package as `pkg-<name>` so a single
    # component (e.g. `pkg-zlib`, `pkg-gcc`) can be built/benchmarked in
    # isolation rather than only the whole OS. packageNames comes from the
    # structural filesystem discovery pass, so enumerating flake outputs does
    # not force every package or trigger unrelated IFDs.
    pkgPackages = aos: let
      p = aos.pkgs;
    in
      builtins.listToAttrs (map (name: {
          name = "pkg-${name}";
          value = p.${name};
        })
        p.packageNames);

    containerPackages = system: aos: production:
      builtins.listToAttrs (
        builtins.concatMap (
          name: let
            container = aos.containerImages.${name};
            platform = container.platforms.${system};
            coordinated =
              if name == "aos"
              then production
              else coordinatedContainer "server" name system;
          in [
            {
              name = "container-${name}-oci";
              value = platform.ociLayout;
            }
            {
              name = "container-${name}-docker";
              value = platform.dockerArchive;
            }
            {
              name = "container-${name}-metadata";
              value = platform.metadata;
            }
            {
              name = "container-${name}-index";
              value = coordinated.ociIndex;
            }
            {
              name = "container-${name}-platform-index";
              value = container.ociIndex;
            }
            {
              name = "container-${name}-evidence";
              value = coordinated.evidence;
            }
            {
              name = "container-${name}-publication-inputs";
              value = coordinated.publicationInputs;
            }
            {
              name = "container-${name}-qualification";
              value = coordinated.check;
            }
          ]
        ) (builtins.attrNames aos.containerImages)
      );

    experimentalContainerPackages = system: aos: coordinated: let
      container = aos.systems.aos-experimental.build.defaultContainer;
      platform = container.platforms.${system};
    in {
      container-aos-experimental-oci = platform.ociLayout;
      container-aos-experimental-docker = platform.dockerArchive;
      container-aos-experimental-metadata = platform.metadata;
      container-aos-experimental-index = coordinated.ociIndex;
      container-aos-experimental-platform-index = container.ociIndex;
      container-aos-experimental-evidence = coordinated.evidence;
      container-aos-experimental-publication-inputs = coordinated.publicationInputs;
      container-aos-experimental-qualification = coordinated.check;
    };

    # The complete gate set. Its VM, fleet, and qualification checks boot
    # guests under KVM on the builder, so they exist only for the coordinator.
    coordinatorChecks = let
      system = coordinatorSystem;
      production = productionContainer system;
      aos = import ./. (aosArgsFor system
        // {
          containerPublicationInputsOverride = production.publicationInputs;
        });
    in
      {
        aos = aos.pkgs.aos;

        format = aos.pkgs.mkDerivation {
          pname = "aos-format-check";
          version = "0";
          src = ./.;
          buildDeps = [aos.pkgs.alejandra];
          phases = [
            {
              name = "check";
              script = ''
                alejandra --check $src
                mkdir -p $out
                echo "Format check passed" > $out/result
              '';
            }
          ];
        };

        eval = aos.checks.eval;
        rust-cargo-artifacts = aos.checks.rust.cargo-artifacts;
        rust-aos = aos.checks.rust.aos;
        rust-aos-test-targets = aos.checks.rust.aos-test-targets;
        advisories = aos.checks.advisories;
      }
      // flattenAttrs "eval" (builtins.removeAttrs aos.checks.eval-suites ["core"])
      // flattenAttrs "formal" aos.checks.formal
      // flattenAttrs "build" aos.checks.build
      // flattenAttrs "downstream" aos.checks.downstream
      // flattenAttrs "container" aos.checks.container
      // flattenAttrs "qualification" (builtins.removeAttrs aos.checks.qualification ["inventory"])
      // {
        container-multi-platform = production.check;
      }
      # Per-system module checks: server-boot-basics, edge-boot-basics, etc.
      // flattenAttrs "server" aos.systems.server.checks
      // flattenAttrs "edge" aos.systems.edge.checks
      # Package integration checks
      // flattenAttrs "integration" aos.checks.integration
      # Fleet tests (multi-VM)
      // flattenAttrs "fleet" aos.checks.fleet;

    # Checks for a cross-built system. Every derivation in that package set
    # is scheduled on the coordinator, so only checks whose meaning survives
    # cross-compilation are kept. Each excluded group has its reason here:
    #
    # - `format` reads only the source tree; the coordinator copy covers it.
    # - `eval` and its suites assert native evaluation fixtures whose probes
    #   execute host packages during the build.
    # - `rust-aos` and `rust-cargo-artifacts` execute test binaries on the
    #   builder. `rust-aos-test-targets` still compiles every target.
    # - `build`, `container`, `qualification`, `server`, `edge`,
    #   `integration`, and `fleet` boot guests under KVM. Release
    #   qualification runs aarch64-linux images and containers in a TCG
    #   guest from the coordinator's executor instead.
    # - `container-multi-platform` is one coordinated check for every
    #   platform and is already a coordinator check.
    crossChecks = system: let
      aos = aosFor system;
    in
      {
        aos = aos.pkgs.aos;
        rust-aos-test-targets = aos.checks.rust.aos-test-targets;
        advisories = aos.checks.advisories;
      }
      // flattenAttrs "downstream" aos.checks.downstream;
  in {
    aosSystems = genAttrs systems (system: (aosFor system).systems);

    # The complete package set. Downstream flakes read package attributes
    # here and take builders from the `lib` output below; only the names that
    # docs/engineering/downstream/flake-api.md lists are a stable contract.
    legacyPackages = genAttrs systems (system: (aosFor system).pkgs);

    # The versioned downstream builder contract. Builders close over a package
    # set built for one platform, so the output is keyed by system like
    # `packages`: `aos.lib.${system}.mkDerivation`. The contract is
    # docs/engineering/downstream/flake-api.md.
    lib = genAttrs systems (system: (aosFor system).downstreamLib);

    # Downstream CI runs this to fail when any AOS toolchain would build
    # locally instead of downloading. Each copy embeds both Linux toolchain
    # sets, so one machine can check every platform's cache coverage.
    apps = genAttrs systems (system: {
      toolchain-cache-check = {
        type = "app";
        program = "${toolchainCacheCheck system}/bin/toolchain-cache-check";
        meta.description = "Fail when any AOS toolchain would build locally instead of downloading";
      };
    });

    templates = rec {
      downstream = {
        path = ./templates/downstream;
        description = "A minimal repository that builds with AOS as its only flake input";
      };
      default = downstream;
    };

    packages = genAttrs systems (
      system: let
        aos = aosFor system;
        production = productionContainer system;
        experimental = experimentalContainer system;
        individualPackages = pkgPackages aos;
        containers =
          containerPackages system aos production
          // experimentalContainerPackages system aos experimental;
        allPackages = aos.pkgs.mkDerivation {
          pname = "aos-all-packages";
          version = "0";
          src = null;
          # String inputs build every package without running any of them;
          # cross-built packages cannot be build dependencies.
          packagePaths = map toString (builtins.attrValues individualPackages);
          phases = [
            {
              name = "assemble";
              script = ''
                mkdir -p $out
                echo "PASS" > $out/result
              '';
            }
          ];
        };
      in
        {
          default = aos.pkgs.aos;
          aos = aos.pkgs.aos;

          apm = aos.pkgs.aos.apm;
          apr = aos.pkgs.aos.apr;
          toolchain-cache-check = toolchainCacheCheck system;
          all = allPackages;
        }
        # Releases run on the coordinator only. Its tooling installs the
        # hosted aarch64-linux executor, exported there as
        # `qualification-executor-aarch64-linux`.
        // coordinatorOnly system (
          {release-tooling = aos.releaseTooling;}
          // qualificationExecutorPackages system aos
        )
        // systemPackages aos
        // containers
        // individualPackages
    );

    # A dev shell runs on the machine that enters it. Its `system` is the
    # shell's own platform, and every tool on its PATH, including the builder
    # bash, comes from that platform's package set. On aarch64-linux those
    # tools are cross-built, so they download from the cache or build on an
    # x86_64-linux builder and then run natively.
    devShells = genAttrs systems (
      system: let
        aos = aosFor system;
        devNixConfig = import ./tools/dev/nix-config.nix;
        devLauncher = aos.pkgs.writeShellScriptBin "aos-dev" ''
          exec ${aos.pkgs.bash}/bin/bash "''${AOS_DEV_ROOT:?Enter the AOS dev shell first}/tools/dev/aos-dev" "$@"
        '';
        configurationLowerCargoEnv = import ./pkgs/boot/_aos-configuration-lower/cargo-env.nix {
          inherit (aos.pkgs) erofs-utils util-linux;
          packageRuntime = aos.pkgs.aos.packageRuntime;
        };
        cargoBuildPackages = [
          aos.pkgs.rust
          aos.pkgs.rust.dev
          aos.pkgs.bootstrapTools
          aos.pkgs.cmake
          aos.pkgs.coreutils
          aos.pkgs.perl
          aos.pkgs.pkg-config
          aos.pkgs.openssl
          aos.pkgs.sqlite
          aos.pkgs.libssh2
          aos.pkgs.zlib
          aos.pkgs.protobuf
        ];
        cargoTestPackages = [
          aos.pkgs.cargo-nextest
          aos.pkgs.cargo-hakari
          # The full dev shell supplies AOS-built tools for integration tests.
          aos.pkgs.git
          aos.pkgs.gnupg
          aos.pkgs.openssh
          aos.pkgs.sbsigntools
          aos.pkgs.systemd
          aos.pkgs.tar
          aos.pkgs.zstd
          aos.pkgs.which
        ];
        # Per-target cargo rustflags env var for the dev-shell host. Used to
        # inject an OpenSSL rpath for native `cargo build` (see shellHook)
        # without disturbing the wasm32 rustflags in crates/.cargo/config.toml:
        # a plain RUSTFLAGS would replace those and break the Workers build.
        cargoHostRustflagsVar = builtins.getAttr system {
          "x86_64-linux" = "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS";
          "aarch64-linux" = "CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUSTFLAGS";
        };
        mkDevShell = name: packages: let
          livePackageRuntime = name == "aos-cargo-dev";
          # A string fallback supports `nix develop --file /checkout/cargo-shell.nix`
          # from another directory without importing that unfiltered checkout.
          checkoutRoot = builtins.toString ./.;
          binPath = builtins.concatStringsSep ":" (map (p: "${p}/bin") ([devLauncher aos.pkgs.bash aos.pkgs.nix aos.pkgs.alejandra aos.pkgs.acl] ++ packages));
        in
          builtins.derivation {
            inherit (configurationLowerCargoEnv) AOS_MKFS_EROFS AOS_FSCK_EROFS AOS_MOUNT AOS_UMOUNT;
            AOS_PACKAGE_RUNTIME =
              if livePackageRuntime
              then ""
              else configurationLowerCargoEnv.AOS_PACKAGE_RUNTIME;
            inherit name system;
            outputs = ["out"];
            builder = "${aos.pkgs.bash}/bin/bash";
            args = [
              "-c"
              "echo 'Use nix develop, not nix build' >&2; ${aos.pkgs.coreutils}/bin/mkdir -p $out"
            ];
            shellHook =
              (
                if binPath != ""
                then ''
                  export PATH="${binPath}''${PATH:+:$PATH}"
                ''
                else ""
              )
              + ''
                # Resolve the live tree at shell entry. Interpolating a Nix path
                # here would copy generated build outputs into the store.
                # Explicit paths outside a checkout select AOS_DEV_ROOT at runtime.
                if [ -z "''${AOS_DEV_ROOT:-}" ]; then
                  aos_dev_checkout=$(${aos.pkgs.git}/bin/git rev-parse --show-toplevel 2>/dev/null || true)
                  if [ -f "$aos_dev_checkout/tools/dev/aos-dev" ]; then
                    export AOS_DEV_ROOT="$aos_dev_checkout"
                  else
                    export AOS_DEV_ROOT="${checkoutRoot}"
                  fi
                  unset aos_dev_checkout
                fi
                ${aos.lib.optionalString livePackageRuntime ''
                  # Cargo-first development uses the local binary built by the caller.
                  export AOS_PACKAGE_RUNTIME="$(${aos.pkgs.coreutils}/bin/realpath -m -- "''${CARGO_TARGET_DIR:-$AOS_DEV_ROOT/crates/target}/debug/aos-package-runtime")"
                ''}
                export NIX_CONFIG="''${NIX_CONFIG:+$NIX_CONFIG
                }${devNixConfig.text}"
                export RUST_SRC_PATH="${aos.pkgs.rust.dev}/lib/rustlib/src/rust/library"
                export OPENSSL_DIR="${aos.pkgs.openssl}"
                export OPENSSL_NO_VENDOR=1
                export AOS_LIBSSH2_PREFIX="${aos.pkgs.libssh2}"
                export LIBSQLITE3_SYS_USE_PKG_CONFIG=1
                export PKG_CONFIG_PATH="${aos.pkgs.libssh2}/lib/pkgconfig:${aos.pkgs.openssl}/lib/pkgconfig:${aos.pkgs.sqlite}/lib/pkgconfig:${aos.pkgs.zlib}/lib/pkgconfig''${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
                # OPENSSL_DIR above only lets `openssl-sys` *link* against the AOS
                # OpenSSL and pkg-config above only let native crates link against
                # the AOS libraries; the resulting binary still records SONAMEs.
                # Bake both library directories into native cargo binaries so
                # they run directly without an LD_LIBRARY_PATH that would poison
                # the `nix` subprocesses they launch. Use the AOS-built LLD
                # (already in pkgs.rust's closure) via GCC's -fuse-ld=lld and -B
                # so native links run multithreaded without shadowing cc/ar/nm.
                export ${cargoHostRustflagsVar}="-C link-arg=-fuse-ld=lld -C link-arg=-B${aos.pkgs.llvm}/bin -C link-arg=-Wl,-rpath,${aos.pkgs.openssl}/lib -C link-arg=-Wl,-rpath,${aos.pkgs.sqlite}/lib -C link-arg=-Wl,-rpath,${aos.pkgs.libssh2}/lib -C link-arg=-Wl,-rpath,${aos.pkgs.zlib}/lib"
                # Bound libtest's default thread pool on high-core-count hosts
                # so single-process `cargo test` runs do not spawn hundreds of
                # threads contending on SQLite and allocator mutexes. Leave any
                # caller-supplied RUST_TEST_THREADS untouched.
                if [ -z "''${RUST_TEST_THREADS:-}" ]; then
                  aos_test_threads=$(${aos.pkgs.coreutils}/bin/nproc 2>/dev/null || echo 8)
                  if [ "$aos_test_threads" -gt 8 ]; then
                    aos_test_threads=8
                  fi
                  export RUST_TEST_THREADS="$aos_test_threads"
                  unset aos_test_threads
                fi
              '';
          };
      in
        {
          default = mkDevShell "aos-dev" ([
              aos.pkgs.aos
              aos.pkgs.aos.apm
              aos.pkgs.aos.apr
              aos.pkgs.just
            ]
            ++ cargoBuildPackages
            ++ cargoTestPackages);
          cargo = mkDevShell "aos-cargo-dev" cargoBuildPackages;
        }
        # The operator shell for canonical releases: only the installed
        # release tooling closure, whose wrappers export AOS_RELEASE_TOOLING
        # so `aos release` binds that closure and finds its executors.
        # Releases run on the coordinator only.
        // coordinatorOnly system {
          release = builtins.derivation {
            name = "aos-release";
            inherit system;
            outputs = ["out"];
            builder = "${aos.pkgs.bash}/bin/bash";
            args = [
              "-c"
              "echo 'Use nix develop .#release, not nix build' >&2; ${aos.pkgs.coreutils}/bin/mkdir -p $out"
            ];
            shellHook = ''
              export PATH="${aos.releaseTooling}/bin''${PATH:+:$PATH}"
            '';
          };
        }
    );

    formatter = genAttrs systems (system: (aosFor system).pkgs.alejandra);

    checks = genAttrs systems (
      system:
        if system == coordinatorSystem
        then coordinatorChecks
        else crossChecks system
    );
  };
}
