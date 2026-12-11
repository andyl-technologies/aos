{
  pkgs,
  lib,
  attrPath ? "checks.crucible.phase2.qemuExactSnapshotRestore",
  checkpointDeltaFlight ?
    import ./phase2-qemu-checkpoint-delta-flight.nix {
      inherit pkgs lib;
    },
  dependencies ? [],
}: let
  crucibleSrc = import ../../pkgs/tools/crucible/_source.nix {inherit lib;};
  cargoDeps = import ./_cargo-deps.nix {inherit pkgs lib;};
  busySmpGuest = import ./phase2-qemu-live-plugin-quantum-smp-guest.nix {
    inherit pkgs;
    guestVcpus = 2;
    guestIdle = false;
    startAps = false;
  };
  blockInitramfs = import ./phase2-qemu-live-block-io-guest.nix {inherit pkgs;};
in
  pkgs.mkDerivation {
    pname = "crucible-phase2-qemu-exact-snapshot-restore";
    version = "0";
    src = crucibleSrc;
    buildDeps =
      [
        pkgs.coreutils
        pkgs.crucible-qemu-plugin
        pkgs.grep
        pkgs.qemu-crucible
        pkgs.rust
        pkgs.sed
        pkgs.sqlite
        checkpointDeltaFlight
      ]
      ++ dependencies;
    runtimeDeps = [pkgs.sqlite];
    GUEST_KERNEL = "${busySmpGuest}/smp-idle-guest.elf";
    GUEST_KERNEL_IS_FILE = "1";
    DISKLESS_INITRD = "";
    BLOCK_INITRD = "${blockInitramfs}/initrd.img";
    GUEST_FIRMWARE = "${pkgs.qemu-crucible}/share/qemu/bios-256k.bin";
    GUEST_KERNEL_APPEND = "console=ttyS0 rdinit=/init quiet nokaslr norandmaps random.trust_cpu=off net.ifnames=0 nohz=off";
    CRUCIBLE_EXACT_TIMEOUT_SECS = "240";
    ATTR_PATH = attrPath;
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
          if [ -d source ] && [ -f source/crates/Cargo.toml ]; then cd source; fi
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
        name = "run-real-exact-snapshot";
        script = ''
          set -eu
          if [ -d source ] && [ -f source/crates/Cargo.toml ]; then cd source; fi
          qemu_lib_tests="$TMPDIR/crucible-qemu-lib-tests"
          cargo test --frozen --offline \
            --target-dir "$TMPDIR/exact-snapshot-target" \
            --manifest-path crates/Cargo.toml -p crucible-qemu-host --lib \
            -- --list > "$qemu_lib_tests"
          run_exact_qemu_test() {
            test_name="$1"
            grep -Fqx "$test_name: test" "$qemu_lib_tests"
            cargo test --frozen --offline \
              --target-dir "$TMPDIR/exact-snapshot-target" \
              --manifest-path crates/Cargo.toml -p crucible-qemu-host --lib \
              "$test_name" -- --exact --include-ignored --test-threads=1
          }
          run_exact_qemu_test \
            node::exact_snapshot::capture_admission_tests::capture_admission_rejects_another_modeled_node
          run_exact_qemu_test \
            node_factory::tests::factory_assembles_node_with_exact_snapshot_qmp_control

          grep -Fqx PASS "${checkpointDeltaFlight}/result"
          grep -Fqx 'patched_fixture_exercised=true' \
            "${checkpointDeltaFlight}/result"
          grep -Fqx 'checkpoint_restore_equal=true' \
            "${checkpointDeltaFlight}/result"
          grep -Fqx 'direct_delta_reconstruction_equal=true' \
            "${checkpointDeltaFlight}/result"
          mkdir -p "$out"
          {
            printf 'PASS\n'
            printf 'attr_path=%s\n' "$ATTR_PATH"
            printf 'scope=compiled-operation-specific-exact-checkpoint-admission\n'
            printf 'proven=identity-bound-admission,live-capture-and-restore,descriptor-backed-restore\n'
          } > "$out/result"
        '';
      }
    ];
  }
