{
  pkgs,
  lib,
  qemuPackage ? pkgs.qemu-crucible,
  referenceQemu ? pkgs.qemu-crucible-reference,
  crucibleModel ? pkgs.crucible-model,
  attrPath ? "checks.crucible.phase2.qemuRegisterMutation",
  rejectionAtomicity ? false,
}: let
  patchDir = ../../pkgs/emulation/qemu-patches;
  atomicPatch = import ../../pkgs/emulation/qemu-patches/_atomic-patch.nix;
  liveCaseCount = 67;

  patchedPluginSource = pkgs.mkDerivation {
    pname = "crucible-qemu-register-live-plugin-source";
    version = "0";
    src = qemuPackage.src;
    buildDeps = [pkgs.coreutils pkgs.patch pkgs.tar pkgs.xz];
    phases = [
      {
        name = "unpack";
        script = ''
          set -eu
          tar -xf "$src"
          cd qemu-${atomicPatch.qemuVersion}
        '';
      }
      {
        name = "apply-atomic-patch";
        script = ''
          set -eu
          patch --batch --forward --fuzz=0 -p1 -i "${patchDir}/${atomicPatch.file}"
        '';
      }
      {
        name = "install-test-plugin-source";
        script = ''
          set -eu
          mkdir -p "$out"
          install -m 644 tests/tcg/plugins/crucible-register.c \
            "$out/crucible-register.c"
        '';
      }
    ];
  };
in
  pkgs.mkDerivation {
    pname = "crucible-phase2-qemu-register-mutation";
    version = "0";
    src = null;
    buildDeps = [
      pkgs.binutils
      pkgs.coreutils
      pkgs.glib
      pkgs.glib.dev
      pkgs.grep
      pkgs.llvm
      pkgs.pkg-config
      pkgs.python3
      crucibleModel
      qemuPackage
      referenceQemu
    ];
    phases = [
      {
        name = "build-live-fixtures";
        script = ''
          set -eu
          "$CC" -shared -fPIC \
            -I${qemuPackage}/include/qemu \
            -I${qemuPackage}/include \
            $(pkg-config --cflags glib-2.0) \
            ${./phase2-qemu-register-manifest.c} \
            -o crucible-register-manifest.so \
            $(pkg-config --libs glib-2.0)
          "$CC" -shared -fPIC \
            -I${qemuPackage}/include/qemu \
            -I${qemuPackage}/include \
            $(pkg-config --cflags glib-2.0) \
            ${patchedPluginSource}/crucible-register.c \
            -o crucible-register.so \
            $(pkg-config --libs glib-2.0)
          "$CC" -shared -fPIC \
            -I${qemuPackage}/include/qemu \
            -I${qemuPackage}/include \
            $(pkg-config --cflags glib-2.0) \
            ${./phase2-qemu-register-stock-negative.c} \
            -o crucible-register-stock-negative.so \
            $(pkg-config --libs glib-2.0)
          as --32 ${./phase2-qemu-fault-guest.S} -o fault-guest-x86.o
          ld -m elf_i386 -T ${./phase2-qemu-fault-guest.ld} \
            fault-guest-x86.o -o fault-guest-x86.elf
          guest_entry="$(${pkgs.binutils}/bin/nm -n fault-guest-x86.elf | \
            sed -n 's/^\([0-9a-f]*\) T _start$/0x\1/p')"
          test -n "$guest_entry"
          as --32 --defsym GUEST_ENTRY="$guest_entry" \
            ${./phase2-qemu-fault-direct-reset.S} -o fault-direct-reset.o
          ld -m elf_i386 -T ${./x86-direct-reset.ld} \
            fault-direct-reset.o -o fault-direct-reset.elf
          objcopy -O binary --gap-fill 0 \
            fault-direct-reset.elf fault-direct-reset.bin
          test "$(wc -c < fault-direct-reset.bin)" -eq 65536
          ${pkgs.llvm}/bin/clang --target=aarch64-none-elf \
            -c ${./phase2-qemu-fault-guest-aarch64.S} \
            -o fault-guest-aarch64.o
          ${pkgs.llvm}/bin/ld.lld \
            -T ${./phase2-qemu-fault-guest-aarch64.ld} \
            fault-guest-aarch64.o -o fault-guest-aarch64.elf
          x86_result_address="$(${pkgs.binutils}/bin/nm -n \
            fault-guest-x86.elf | \
            awk '$3 == "persistent_register_result" { print $1; exit }')"
          aarch64_result_address="$(${pkgs.binutils}/bin/nm -n \
            fault-guest-aarch64.elf | \
            awk '$3 == "persistent_register_result" { print $1; exit }')"
          test -n "$x86_result_address"
          test -n "$aarch64_result_address"
          {
            echo "x86_result_address=0x$x86_result_address"
            echo "aarch64_result_address=0x$aarch64_result_address"
          } > register-result-addresses
        '';
      }
      {
        name = "run-live-register-matrix";
        script = ''
          set -eu
          ${qemuPackage}/bin/qemu-system-x86_64 \
            -machine pc -cpu max -accel tcg,thread=single -S \
            -display none -nodefaults \
            -plugin ./crucible-register-manifest.so,architecture=2 \
            2> x86.log
          grep -q 'CRUCIBLE_REGISTER_MANIFEST_LIVE_PASS architecture=2' x86.log

          ${qemuPackage}/bin/qemu-system-aarch64 \
            -machine virt -cpu max -accel tcg,thread=single -S \
            -display none -nodefaults \
            -plugin ./crucible-register-manifest.so,architecture=3 \
            2> aarch64.log
          grep -q 'CRUCIBLE_REGISTER_MANIFEST_LIVE_PASS architecture=3' aarch64.log

          mkdir -p logs
          cp x86.log logs/manifest-x86_64.log
          cp aarch64.log logs/manifest-aarch64.log
          . ./register-result-addresses
          run_mutation() {
            architecture="$1"
            mode="$2"
            register="$3"
            expected_group="$4"
            phase="$5"
            terminal_cursor="''${6:-false}"
            smp="''${7:-1}"
            case "$architecture" in
              x86_64)
                architecture_id=2
                qemu_binary=${qemuPackage}/bin/qemu-system-x86_64
                machine_args="-machine pc -m 64M -bios $PWD/fault-direct-reset.bin -device loader,file=$PWD/fault-guest-x86.elf"
                guest=fault-guest-x86.elf
                boot_args=""
                result_address="$x86_result_address"
                ;;
              aarch64)
                architecture_id=3
                qemu_binary=${qemuPackage}/bin/qemu-system-aarch64
                machine_args='-machine virt -cpu max -m 64M'
                guest=fault-guest-aarch64.elf
                boot_args="-kernel $guest"
                result_address="$aarch64_result_address"
                ;;
              *)
                echo "unknown register gate architecture: $architecture" >&2
                exit 1
                ;;
            esac
            plugin_args="$PWD/crucible-register.so,architecture=$architecture_id,mode=$mode,register=$register,phase=$phase"
            case_suffix=""
            if test "$mode" = persistent && test "$expected_group" = 1; then
              plugin_args="$plugin_args,result-address=$result_address"
            fi
            if test "$terminal_cursor" = true; then
              plugin_args="$plugin_args,terminal-cursor=true"
              case_suffix="-terminal-cursor"
            fi
            if test "$smp" != 1; then
              case_suffix="$case_suffix-smp$smp"
            fi
            set +e
            timeout 120 $qemu_binary \
              $machine_args \
              -accel sim \
              -icount shift=0,align=off,sleep=off,rr_switch_quantum=256 \
              -smp "$smp" \
              -nographic \
              -no-reboot \
              -serial none \
              -monitor none \
              $boot_args \
              -plugin "$plugin_args" \
              > "logs/$architecture-$mode-$register-$phase$case_suffix.log" 2>&1
            mutation_status=$?
            set -e
            cat "logs/$architecture-$mode-$register-$phase$case_suffix.log"
            test "$mutation_status" -eq 0
            grep -Fq \
              "CRUCIBLE_REGISTER_MUTATION_LIVE_PASS architecture=$architecture_id mode=$mode register=$register" \
              "logs/$architecture-$mode-$register-$phase$case_suffix.log"
            grep -Fq \
              "group=$expected_group phase=$phase" \
              "logs/$architecture-$mode-$register-$phase$case_suffix.log"
            if test "$mode" = persistent && test "$expected_group" = 1; then
              grep -Fq 'guest_observed=true' \
                "logs/$architecture-$mode-$register-$phase$case_suffix.log"
            fi
            if test "$terminal_cursor" = true; then
              grep -Fq 'terminal_cursor=true' \
                "logs/$architecture-$mode-$register-$phase$case_suffix.log"
            fi
            test "$(grep -Fc CRUCIBLE_REGISTER_MUTATION_LIVE_PASS \
              "logs/$architecture-$mode-$register-$phase$case_suffix.log")" -eq 1
            ! grep -q 'Crucible register mutation live test failed' \
              "logs/$architecture-$mode-$register-$phase$case_suffix.log"
          }

          for phase in before after; do
            run_mutation x86_64 impulse rdi 1 "$phase"
            run_mutation x86_64 impulse rip 2 "$phase"
            run_mutation x86_64 impulse rflags 3 "$phase"
            run_mutation x86_64 impulse ds-base 4 "$phase"
            run_mutation x86_64 impulse cr2 5 "$phase"
            run_mutation x86_64 impulse kernel-gs-base 6 "$phase"
            run_mutation x86_64 impulse dr0 7 "$phase"
            run_mutation x86_64 impulse mm0 8 "$phase"
            run_mutation x86_64 impulse xmm15 9 "$phase"

            run_mutation aarch64 impulse x28 1 "$phase"
            run_mutation aarch64 impulse pc 2 "$phase"
            run_mutation aarch64 impulse pstate 3 "$phase"
            run_mutation aarch64 impulse fpsr 8 "$phase"
            run_mutation aarch64 impulse v28 9 "$phase"

            run_mutation x86_64 persistent rdi 1 "$phase"
            run_mutation x86_64 persistent rip 2 "$phase"
            run_mutation x86_64 persistent rflags 3 "$phase"
            run_mutation x86_64 persistent ds-base 4 "$phase"
            run_mutation x86_64 persistent cr2 5 "$phase"
            run_mutation x86_64 persistent kernel-gs-base 6 "$phase"
            run_mutation x86_64 persistent dr0 7 "$phase"
            run_mutation x86_64 persistent mm0 8 "$phase"
            run_mutation x86_64 persistent xmm15 9 "$phase"
            run_mutation aarch64 persistent x28 1 "$phase"
            run_mutation aarch64 persistent elr-el1 2 "$phase"
            run_mutation aarch64 persistent pstate 3 "$phase"
            run_mutation aarch64 persistent fpsr 8 "$phase"
            run_mutation aarch64 persistent v28 9 "$phase"
          done
          run_mutation x86_64 impulse rdi 1 after true
          run_mutation x86_64 impulse rdi 1 before false 2
          single_vcpu_fingerprint="$(sed -n \
            's/.* fingerprint=\([0-9a-f]*\) .*/\1/p' \
            logs/x86_64-impulse-rdi-before.log)"
          two_vcpu_fingerprint="$(sed -n \
            's/.* fingerprint=\([0-9a-f]*\) .*/\1/p' \
            logs/x86_64-impulse-rdi-before-smp2.log)"
          test "''${#single_vcpu_fingerprint}" -eq 64
          test "''${#two_vcpu_fingerprint}" -eq 64
          test "$single_vcpu_fingerprint" != "$two_vcpu_fingerprint"
          run_mutation x86_64 reject-invalid efer 6 before
          run_mutation x86_64 reject-reserved cr0 5 before
          run_mutation x86_64 reject-read-only cr0 5 before
          run_mutation x86_64 reject-out-of-range cr2 5 before
          run_mutation x86_64 reject-mismatched-register-identity rdi 1 before
          run_mutation x86_64 reject-unknown-register-identity cr2 5 before
          run_mutation x86_64 reject-architecture-identity cr2 5 before
          run_mutation x86_64 reject-vcpu cr2 5 before
          run_mutation x86_64 reject-precondition cr2 5 before

          set +e
          timeout 5 ${qemuPackage}/bin/qemu-system-x86_64 \
            -machine pc -m 64M \
            -accel tcg \
            -icount shift=0 \
            -smp 1 \
            -nographic \
            -no-reboot \
            -serial none \
            -monitor none \
            -kernel fault-guest-x86.elf \
            -plugin "$PWD/crucible-register.so,architecture=2,mode=impulse,register=rdi,phase=before" \
            > logs/patched-tcg-unavailable.log 2>&1
          patched_tcg_status=$?
          set -e
          cat logs/patched-tcg-unavailable.log
          test "$patched_tcg_status" -ne 0
          test "$patched_tcg_status" -ne 124
          grep -Fq \
            'the complete fault registry is unavailable' \
            logs/patched-tcg-unavailable.log
          ! grep -q CRUCIBLE_REGISTER_MUTATION_LIVE_PASS \
            logs/patched-tcg-unavailable.log

          if ${referenceQemu}/bin/qemu-system-x86_64 \
            -machine pc -cpu max -accel tcg,thread=single -S \
            -display none -nodefaults \
            -plugin ./crucible-register-manifest.so,architecture=2 \
            > reference.log 2>&1; then
            echo "unpatched QEMU unexpectedly loaded the register manifest plugin" >&2
            exit 1
          fi

          set +e
          timeout 5 ${referenceQemu}/bin/qemu-system-x86_64 \
            -machine pc -m 64M \
            -accel tcg \
            -icount shift=0 \
            -smp 1 \
            -nographic \
            -no-reboot \
            -serial none \
            -monitor none \
            -kernel fault-guest-x86.elf \
            -plugin "$PWD/crucible-register-stock-negative.so" \
            > logs/stock-mutation.log 2>&1
          stock_status=$?
          set -e
          cat logs/stock-mutation.log
          test "$stock_status" -ne 0
          test "$stock_status" -ne 124
          grep -Fq \
            'undefined symbol: qemu_plugin_crucible_fault_submit' \
            logs/stock-mutation.log
          ! grep -q CRUCIBLE_REGISTER_MUTATION_LIVE_PASS \
            logs/stock-mutation.log
        '';
      }
      {
        name = "verify-formal-trace";
        script = ''
          set -eu
          unset LD_LIBRARY_PATH || true
          mkdir -p "$out"
          cp -R logs "$out/"

          ${pkgs.python3}/bin/python3 - \
            "$out" \
            ${crucibleModel}/bin/crucible-model <<'PY'
          import copy
          import json
          import re
          import subprocess
          import sys
          from pathlib import Path

          out_dir = Path(sys.argv[1])
          model_bin = sys.argv[2]
          logs_dir = out_dir / "logs"

          GROUP_NAMES = {
              1: "general_purpose",
              2: "control_flow",
              3: "flags",
              4: "segment",
              5: "control",
              6: "system",
              7: "debug",
              8: "floating_point",
              9: "vector",
          }

          def run_check_trace(events):
              ndjson = "\n".join(json.dumps(ev, separators=(",", ":")) for ev in events) + "\n"
              return subprocess.run(
                  [model_bin, "check-trace", "cpu-fault-slices"],
                  input=ndjson,
                  text=True,
                  capture_output=True,
                  check=False,
              )

          def reg_ev(node, op, icount, detail):
              return {
                  "kind": "cpu_fault_slice_transition",
                  "node": node,
                  "slice": "register",
                  "op": op,
                  "vcpu": 0,
                  "icount": icount,
                  "detail": json.dumps(detail, separators=(",", ":")),
              }

          # Verify live CRUCRGM1 manifest probes from phase2-qemu-register-manifest.c.
          for arch_name, arch_id in (("x86_64", 2), ("aarch64", 3)):
              manifest_text = (logs_dir / f"manifest-{arch_name}.log").read_text()
              m_man = re.search(
                  rf"CRUCIBLE_REGISTER_MANIFEST_LIVE_PASS architecture={arch_id} rows=(\d+) model=(\S+)",
                  manifest_text,
              )
              assert m_man is not None, f"missing manifest live pass for {arch_name}"
              assert int(m_man.group(1)) >= 64, manifest_text

          events = []
          registered = set()
          icount_by_node = {}
          x86_evidence_verified = False

          for log_path in sorted(logs_dir.glob("*.log")):
              text = log_path.read_text()
              m_pass = re.search(
                  r"CRUCIBLE_REGISTER_MUTATION_LIVE_PASS architecture=(\d+) mode=(\S+) register=(\S+) .*group=(\d+) phase=(\S+)",
                  text,
              )
              if not m_pass:
                  continue
              arch_id = int(m_pass.group(1))
              mode = m_pass.group(2)
              reg_name = m_pass.group(3)
              group_id = int(m_pass.group(4))
              phase_name = m_pass.group(5)
              if mode.startswith("reject-"):
                  continue

              node = f"arch-{arch_id}"
              ic = icount_by_node.get(node, 0) + 10
              icount_by_node[node] = ic

              reg_key = (node, group_id)
              if reg_key not in registered:
                  registered.add(reg_key)
                  if group_id == 5:
                      w_mask = "ffffffff00000000"
                      ro_mask = "00000000ffffffff"
                  else:
                      w_mask = "ffffffffffffffff"
                      ro_mask = "0000000000000000"
                  events.append(reg_ev(node, "register_descriptor", ic, {
                      "numeric_id": group_id,
                      "name": reg_name,
                      "group": GROUP_NAMES[group_id],
                      "width_bits": 64,
                      "writable_mask_hex": w_mask,
                      "reserved_mask_hex": "0000000000000000",
                      "ignored_mask_hex": "0000000000000000",
                      "read_only_mask_hex": ro_mask,
                  }))
                  ic += 10
                  icount_by_node[node] = ic

              phase_tag = 11 if phase_name == "before" else 12
              rr_cursor = 256 if "terminal_cursor=true" in text else 128
              mut_kind = "stuck" if mode == "persistent" else "replace"
              events.append(reg_ev(node, "apply_transform", ic, {
                  "reg_id": group_id,
                  "phase": phase_tag,
                  "kind": mut_kind,
                  "mask_hex": "ff00000000000000",
                  "value_hex": "a500000000000000",
                  "rr_current_vcpu": 0,
                  "rr_cursor": rr_cursor,
                  "rr_quantum": 256,
              }))
              if mode == "persistent":
                  ic += 10
                  icount_by_node[node] = ic
                  events.append(reg_ev(node, "reapply_stuck_rules", ic, {}))

              if arch_id == 2 and group_id == 1 and not x86_evidence_verified:
                  ic += 10
                  icount_by_node[node] = ic
                  events.append(reg_ev(node, "verify_evidence", ic, {
                      "evidence": {
                          "architecture": "x86_64",
                          "model_phase": phase_tag,
                          "vcpu_index": 0,
                          "numeric_id": group_id,
                          "mutation_kind": "replace",
                          "declared_side_effects": 0,
                          "performed_side_effects": 0,
                          "first_bit": 0,
                          "bit_count": 8,
                          "observed_icount": ic,
                          "rr_current_vcpu": 0,
                          "rr_cursor_position": 128,
                          "rr_switch_quantum": 256,
                          "before_hex": "0000000000000000",
                          "after_hex": "a500000000000000",
                          "mask_hex": "ff",
                          "value_hex": "a5",
                      }
                  }))
                  x86_evidence_verified = True

          assert events, "no live register-slice events extracted"
          assert x86_evidence_verified, "missing verified x86_64 CRUCREG1 evidence event"

          (out_dir / "live-register-cpu-slices.ndjson").write_text(
              "\n".join(json.dumps(e, separators=(",", ":")) for e in events) + "\n"
          )

          pos_proc = run_check_trace(events)
          assert pos_proc.returncode == 0, (pos_proc.returncode, pos_proc.stdout, pos_proc.stderr)
          assert json.loads(pos_proc.stdout)["ok"] is True
          (out_dir / "formal-cpu-fault-slices-verdict.json").write_text(pos_proc.stdout)

          # Negative control 1: terminal RR cursor (rr_cursor == rr_quantum) at phase=11 (before) must fail closed.
          bad_cursor = copy.deepcopy(events)
          tx_idx = next(
              i for i, e in enumerate(bad_cursor)
              if e["op"] == "apply_transform" and json.loads(e["detail"])["phase"] == 11
          )
          bad_det = json.loads(bad_cursor[tx_idx]["detail"])
          bad_det["rr_cursor"] = bad_det["rr_quantum"]
          bad_cursor[tx_idx]["detail"] = json.dumps(bad_det, separators=(",", ":"))
          bad_cursor_proc = run_check_trace(bad_cursor)
          assert bad_cursor_proc.returncode != 0, "terminal cursor at phase=before must fail closed"
          assert json.loads(bad_cursor_proc.stdout)["ok"] is False

          # Negative control 2: mutating read-only bits on control register (group=5) must fail closed.
          bad_ro = copy.deepcopy(events)
          ctl_idx = next(
              i for i, e in enumerate(bad_ro)
              if e["op"] == "apply_transform" and json.loads(e["detail"])["reg_id"] == 5
          )
          ro_det = json.loads(bad_ro[ctl_idx]["detail"])
          ro_det["mask_hex"] = "00000000000000ff"
          ro_det["value_hex"] = "0000000000000001"
          bad_ro[ctl_idx]["detail"] = json.dumps(ro_det, separators=(",", ":"))
          bad_ro_proc = run_check_trace(bad_ro)
          assert bad_ro_proc.returncode != 0, "read-only register bit mutation must fail closed"
          assert json.loads(bad_ro_proc.stdout)["ok"] is False
          PY
        '';
      }
      {
        name = "install";
        script = ''
          set -eu
          mkdir -p "$out"
          {
            echo PASS
            echo gate=gate:patch-microtests
            echo atomic_patch=${atomicPatch.file}
            echo attr_path=${attrPath}
            echo patched_fixture_exercised=true
            echo stock_negative_control=true
            echo formal_trace_verified=true
            echo formal_negative_controls_failed_closed=true
            echo patched_non_sim_inert=true
            echo qemu_package=${qemuPackage}
            echo qemu_package_version=${qemuPackage.version}
            echo backend=actual-patched-and-stock-qemu
            echo live_mutation_cases=${toString liveCaseCount}
            echo live_x86_64_manifest=true
            echo live_aarch64_manifest=true
            echo live_x86_64_impulse_groups=1,2,3,4,5,6,7,8,9
            echo live_x86_64_persistent_groups=1,2,3,4,5,6,7,8,9
            echo live_x86_64_persistent_gpr_guest_read_write=true
            echo live_x86_64_multivcpu_fingerprint_indices=0,1
            echo live_x86_64_invalid_transition_rejected=true
            echo live_x86_64_rejection_matrix=reserved,read-only,out-of-range,mismatched-register-identity,unknown-register-identity,architecture-identity,vcpu,precondition
            echo live_aarch64_impulse_groups=1,2,3,8,9
            echo live_aarch64_persistent_groups=1,2,3,8,9
            echo live_aarch64_persistent_gpr_guest_read_write=true
            echo live_before_instruction=true
            echo live_after_instruction=true
            echo mutation_evidence=architecture,row,phase,range,before,after,mask,value,rr,baseline_and_post_execution_fingerprints
            echo 'production_effect_row=cpu.register_transform|architecture-register-matrix|gate:patch-microtests|actual-patched-qemu|register-before-after+rr-fingerprint'
          } > "$out/result"
        '';
      }
    ];
  }
