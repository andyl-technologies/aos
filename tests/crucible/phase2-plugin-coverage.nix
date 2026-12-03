{
  pkgs,
  lib,
  attrPath ? "checks.crucible.phase2.qemuPluginCoverage",
}: let
  crucibleSrc = import ../../pkgs/tools/crucible/_source.nix {inherit lib;};
  cargoDeps = import ./_cargo-deps.nix {inherit pkgs lib;};
in
  pkgs.mkDerivation {
    pname = "crucible-phase2-plugin-coverage";
    version = "0";
    src = crucibleSrc;

    runtimeDeps = [pkgs.sqlite];

    buildDeps = [
      pkgs.sqlite
      pkgs.glib
      pkgs.glib.dev
      pkgs.pkg-config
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
        name = "verify-qemu11-coverage-callback-ordering";
        script = ''
          set -eu
          qemu_source="$TMPDIR/qemu-coverage-ordering-source"
          mkdir -p "$qemu_source"
          tar -xf ${pkgs.qemu-crucible.src} -C "$qemu_source"
          qemu_tree="$qemu_source/qemu-${pkgs.qemu-crucible.version}"

          awk '
            /void qemu_plugin_flush_cb\(void\)/ { in_flush = 1 }
            in_flush && /qht_iter_remove\(&plugin.dyn_cb_arr_ht, free_dyn_cb_arr, NULL\)/ {
              destroyed = NR
            }
            in_flush && /qht_reset\(&plugin.dyn_cb_arr_ht\)/ { reset = NR }
            in_flush && /plugin_cb__udata\(QEMU_PLUGIN_EV_FLUSH\)/ { notified = NR }
            END {
              exit !(destroyed && reset && notified &&
                     destroyed < notified && reset < notified)
            }
          ' "$qemu_tree/plugins/core.c"
          grep -q 'Must be called from an exclusive or serial context' \
            "$qemu_tree/include/exec/tb-flush.h"
          grep -q 'current_cpu && cpu_in_serial_context(current_cpu)' \
            "$qemu_tree/accel/tcg/tb-maint.c"
          grep -q 'async_safe_run_on_cpu(cs, do_tb_flush' \
            "$qemu_tree/accel/tcg/tb-maint.c"
          awk '
            /icount_start_insn = gen_tb_start\(db, cflags\)/ { prologue = NR }
            /plugin_enabled = plugin_gen_tb_start\(cpu, db\)/ { plugin = NR }
            END { exit !(prologue && plugin && prologue < plugin) }
          ' "$qemu_tree/accel/tcg/translator.c"
          awk '
            /static TCGOp \*gen_tb_start/ { in_start = 1 }
            in_start && /tcg_gen_sub_i32\(count, count/ { subtract = NR }
            in_start && /tcg_gen_brcondi_i32\(TCG_COND_LT, count, 0/ { budget_exit = NR }
            in_start && /tcg_gen_st16_i32\(count, tcg_env/ { reserve = NR }
            in_start && /return icount_start_insn/ { done = NR; in_start = 0 }
            END {
              exit !(subtract && budget_exit && reserve && done &&
                     subtract < budget_exit && budget_exit < reserve && reserve < done)
            }
          ' "$qemu_tree/accel/tcg/translator.c"
          awk '
            /void plugin_gen_tb_end\(CPUState \*cpu, size_t num_insns\)/ { in_end = 1 }
            in_end && /qemu_plugin_tb_trans_cb\(cpu, ptb\)/ { translate = NR }
            in_end && /plugin_gen_inject\(ptb\)/ { inject = NR }
            in_end && /^}/ { in_end = 0 }
            /case PLUGIN_GEN_FROM_TB:/ { from_tb = NR }
            from_tb && /inject_cb\(/ { callback = NR }
            END {
              exit !(translate && inject && translate < inject &&
                     from_tb && callback && from_tb < callback)
            }
          ' "$qemu_tree/accel/tcg/plugin-gen.c"
          grep -Fq 'return (cpu->icount_budget -' \
            "$qemu_tree/accel/tcg/icount-common.c"
          grep -Fq '(cpu->neg.icount_decr.u16.low + cpu->icount_extra));' \
            "$qemu_tree/accel/tcg/icount-common.c"
          grep -Fq 'cpu->neg.icount_decr.u16.low += insns_left' \
            "$qemu_tree/accel/tcg/translate-all.c"
          awk '
            /current_cpu = cpu;/ { current = NR }
            /r = tcg_cpu_exec\(cpu\);/ { execute = NR }
            execute && /icount_process_data\(cpu\);/ { process = NR }
            END { exit !(current && execute && process && current < execute && execute < process) }
          ' "$qemu_tree/accel/tcg/tcg-accel-ops-rr.c"
          awk '
            /int tcg_cpu_exec\(CPUState \*cpu\)/ { in_exec = 1 }
            in_exec && /cpu_exec_start\(cpu\);/ { start = NR }
            in_exec && /ret = cpu_exec\(cpu\);/ { execute = NR }
            in_exec && /cpu_exec_end\(cpu\);/ { finish = NR }
            in_exec && /^}/ { in_exec = 0 }
            END {
              exit !(start && execute && finish &&
                     start < execute && execute < finish)
            }
          ' "$qemu_tree/accel/tcg/tcg-accel-ops.c"
        '';
      }
      {
        name = "compile-coverage-qemu-abi";
        script = ''
          set -eu
          if [ -d source ] && [ -f source/crates/Cargo.toml ]; then
            cd source
          fi
          cc -std=c11 -Wall -Wextra -Werror \
            $(pkg-config --cflags glib-2.0) \
            -I${pkgs.qemu-crucible}/include \
            tests/crucible/phase2-plugin-coverage-abi.c \
            -o "$TMPDIR/phase2-plugin-coverage-abi-model"
          "$TMPDIR/phase2-plugin-coverage-abi-model"
        '';
      }
      {
        name = "run-plugin-coverage";
        script = ''
          set -eu
          if [ -d source ] && [ -f source/crates/Cargo.toml ]; then
            cd source
          fi
          cargo test \
            --frozen \
            --offline \
            --target-dir "$TMPDIR/crucible-plugin-coverage-target" \
            --manifest-path crates/Cargo.toml \
            -p crucible-qemu-plugin \
            coverage_ \
            -- --test-threads=1
          cargo test \
            --frozen \
            --offline \
            --target-dir "$TMPDIR/crucible-plugin-coverage-target" \
            --manifest-path crates/Cargo.toml \
            -p crucible-qemu-shmem \
            --test gate_abi_conformance \
            -- --test-threads=1
          cargo test \
            --frozen \
            --offline \
            --target-dir "$TMPDIR/crucible-plugin-coverage-target" \
            --manifest-path crates/Cargo.toml \
            -p crucible-qemu-host \
            --test mapped_quantum \
            -- --test-threads=1
          cargo test \
            --frozen \
            --offline \
            --target-dir "$TMPDIR/crucible-plugin-coverage-target" \
            --manifest-path crates/Cargo.toml \
            -p crucible-session \
            actor_publishes_ \
            -- --test-threads=1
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
          status=pass
          off_mode=disabled-plan-installs-no-tcg-exec-callback
          coverage_signal=guest-pc-folded-into-fixed-map
          callback_api=stock-qemu-tb-translation-execution-and-flush-plus-exact-entry-helper
          callback_test_evidence=rust-callback-model-and-executable-c-abi-arithmetic-model
          qemu11_flush_ordering=dynamic-callback-arrays-destroyed-and-reset-before-plugin-flush-callback
          qemu11_flush_context=serialized-or-async-exclusive
          exact_entry_math=committed-plus-budget-minus-remaining-minus-tb-insns
          exact_entry_edge_evidence=first-chained-post-refill-next-rr-vcpu-model-plus-early-exit-source-order
          live_qemu_proof=checks.crucible.phase6.basicBlockCoverage
          host_observation_handoff=current-abi-per-vm-spsc-quantum-boundary-unified-event-log
          callback_state=pinned-atomic-singleton-no-locks
          output=bounded-lossless-observation-admitted-to-unified-event-log
          hot_path_when_off=no-registered-callback
          callback_host_time_apis=forbidden
          RESULT
        '';
      }
    ];
  }
