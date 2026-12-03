{
  pkgs,
  lib,
  attrPath ? "checks.crucible.phase5.cliHermeticDiscovery",
  dependencies ? [],
}: let
  crucibleSrc = import ../../pkgs/tools/crucible/_source.nix {inherit lib;};
  cargoDeps = import ./_cargo-deps.nix {inherit pkgs lib;};
in
  pkgs.mkDerivation {
    pname = "crucible-phase5-cli-hermetic-discovery";
    version = "0";
    LIBSQLITE3_SYS_USE_PKG_CONFIG = "1";
    src = crucibleSrc;
    runtimeDeps = [pkgs.sqlite];

    buildDeps = [
      pkgs.coreutils
      pkgs.rust
      pkgs.sed

      pkgs.pkg-config
      pkgs.sqlite
    ];

    ATTR_PATH = attrPath;
    DEPENDENCY_COUNT = toString (builtins.length dependencies);
    DEPENDENCY_PATHS = builtins.concatStringsSep ":" dependencies;

    phases = [
      {
        name = "unpack";
        script = ''
          set -eu
          cp -R "$src" source
          chmod -R u+w source
          cd source
        '';
      }
      {
        name = "configure";
        script = ''
          set -eu
          export CARGO_HOME="$TMPDIR/cargo"
          if [ -d source ] && [ -f source/crates/Cargo.toml ]; then
            cd source
          fi
          mkdir -p "$CARGO_HOME" .cargo
          if [ -f "${cargoDeps}/.cargo/config.toml" ]; then
            sed "s|@vendor@|${cargoDeps}|g" "${cargoDeps}/.cargo/config.toml" \
              > .cargo/config.toml
          else
            printf '[source.crates-io]\nreplace-with = "vendored-sources"\n\n[source.vendored-sources]\ndirectory = "${cargoDeps}"\n\n' \
              > .cargo/config.toml
          fi
        '';
      }
      {
        name = "run-cli-hermetic-discovery";
        script = ''
          set -eu

          if [ -d source ] && [ -f source/crates/Cargo.toml ]; then
            cd source
          fi
          qemu_fixture="$TMPDIR/aos-package-set/qemu"
          plugin_fixture="$TMPDIR/aos-package-set/plugin"
          mkdir -p \
            "$qemu_fixture/bin" \
            "$qemu_fixture/share/aos/crucible" \
            "$plugin_fixture/lib" \
            "$plugin_fixture/nix-support"
          printf '%s\n' \
            '#include <stdio.h>' \
            'int main(void) { puts("qemu-crucible fixture"); return 0; }' \
            > "$TMPDIR/qemu-fixture.c"
          "$CC" "$TMPDIR/qemu-fixture.c" \
            -o "$qemu_fixture/bin/qemu-system-x86_64"
          printf '%s\n' \
            'int qemu_plugin_version = 1;' \
            'void qemu_plugin_install(void) {}' \
            > "$TMPDIR/plugin-fixture.c"
          "$CC" -shared -fPIC "$TMPDIR/plugin-fixture.c" \
            -o "$plugin_fixture/lib/libcrucible_qemu_plugin.so"
          {
            printf 'qemu_plugins_enabled=true\n'
            printf 'qemu_crucible_atomic_patch_applied=true\n'
            printf 'qemu_sim_capability=qemu-crucible\n'
            printf 'qemu_atomic_patch_hash=sha256-test-qemu-atomic-patch\n'
            printf 'qemu_shmem_abi_version=30\n'
            printf 'qemu_shmem_abi=crucible-shmem-abi-v30\n'
            printf 'qemu_shmem_header=include/aos/crucible/crucible_shmem_abi.h\n'
            printf 'qemu_shmem_header_hash=sha256-test-shmem-header\n'
            printf 'qemu_build_id=gate-aos-qemu-build\n'
          } > "$qemu_fixture/share/aos/crucible/qemu-build-identity.env"
          {
            printf 'package=crucible-qemu-plugin\n'
            printf 'qemu_package=qemu-crucible\n'
            printf 'qemu_build_id=gate-aos-qemu-build\n'
            printf 'shmem_abi_version=30\n'
            printf 'shmem_abi=crucible-shmem-abi-v30\n'
            printf 'shmem_generated_header_hash=sha256-test-shmem-header\n'
            printf 'plugin_abi=crucible-shmem-abi-v30\n'
          } > "$plugin_fixture/nix-support/crucible-qemu-plugin-build-info"
          export CRUCIBLE_AOS_QEMU="$qemu_fixture/bin/qemu-system-x86_64"
          export CRUCIBLE_AOS_PLUGIN="$plugin_fixture/lib/libcrucible_qemu_plugin.so"

          cd crates
          cargo test \
            --frozen \
            --offline \
            --target-dir "$TMPDIR/crucible-cli-hermetic-discovery-target" \
            -p crucible-cli \
            cli_hermetic_qemu_discovery \
            -- --test-threads=1
        '';
      }
    ];

    meta = {
      passthru = {
        inherit attrPath dependencies;
      };
    };
  }
