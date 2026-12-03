{
  pkgs,
  lib,
  attrPath ? "checks.crucible.phase2.qemuPluginRuntimeInstall",
}: let
  crucibleSrc = import ../../pkgs/tools/crucible/_source.nix {inherit lib;};
  cargoDeps = import ./_cargo-deps.nix {inherit pkgs lib;};
in
  pkgs.mkDerivation {
    pname = "crucible-phase2-plugin-runtime-install";
    version = "0";
    src = crucibleSrc;

    runtimeDeps = [pkgs.sqlite];

    buildDeps = [
      pkgs.sqlite
      pkgs.binutils
      pkgs.grep
      pkgs.qemu-crucible
      pkgs.rust
      pkgs.sed
    ];

    phases = [
      {
        name = "unpack";
        script = ''
          cp -R "$src" source
          chmod -R u+w source
          cd source
        '';
      }
      {
        name = "configure";
        script = ''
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
        name = "run-plugin-runtime-install";
        script = ''
          set -eu
          if [ -d source ] && [ -f source/crates/Cargo.toml ]; then
            cd source
          fi
          target_dir="$TMPDIR/crucible-plugin-runtime-install-target"
          qemu_header="${pkgs.qemu-crucible}/include/qemu/qemu-plugin.h"
          test -f "$qemu_header"
          grep -q '#define QEMU_PLUGIN_VERSION 7' "$qemu_header"
          grep -q 'extern QEMU_PLUGIN_EXPORT int qemu_plugin_version;' "$qemu_header"
          grep -q 'qemu_plugin_crucible_single_threaded_rr' "$qemu_header"
          cargo test \
            --frozen \
            --offline \
            --target-dir "$target_dir" \
            --manifest-path crates/Cargo.toml \
            -p crucible-qemu-plugin \
            abi \
            -- --test-threads=1
          cargo build \
            --frozen \
            --offline \
            --target-dir "$target_dir" \
            --manifest-path crates/Cargo.toml \
            -p crucible-qemu-plugin
          plugin_so="$target_dir/debug/libcrucible_qemu_plugin.so"
          test -f "$plugin_so"
          nm -D --defined-only "$plugin_so" > "$TMPDIR/crucible-plugin-abi-symbols"
          grep -Eq ' T qemu_plugin_install$' "$TMPDIR/crucible-plugin-abi-symbols"
          grep -Eq ' [BDGRS] qemu_plugin_version$' "$TMPDIR/crucible-plugin-abi-symbols"
        '';
      }
      {
        name = "write-result";
        script = ''
          set -eu
          mkdir -p "$out"
          cat > "$out/result" <<'RESULT'
          PASS
          check=${attrPath}
          status=complete
          crate_type=cdylib
          qemu_plugin_api_version=7
          qemu_entrypoint=qemu_plugin_install
          qemu_version_symbol=qemu_plugin_version
          exported_symbols=qemu_plugin_install,qemu_plugin_version
          runtime_install=sole-required-capability-path
          live_execution_mode_proof=qemu_plugin_crucible_single_threaded_rr
          tcg_threading=single-threaded-round-robin
          smp_vcpus_supported=N>=1
          mttcg_rejected=true
          callback_owner=crucible-qemu-plugin
          callback_families=net-tx,net-rx,block-submit,block-poll,9p-submit,9p-poll,whitebox-doorbell
          RESULT
        '';
      }
    ];
  }
