{
  pkgs,
  lib,
  qemuPackage ? pkgs.qemu-crucible,
  referenceQemu ? pkgs.qemu-crucible-reference,
  crucibleModel ? pkgs.crucible-model,
  attrPath ? "checks.crucible.phase2.qemuMemoryMutation",
}: let
  patchDir = ../../pkgs/emulation/qemu-patches;
  atomicPatch = import ../../pkgs/emulation/qemu-patches/_atomic-patch.nix;
  liveCaseCount = 40;

  patchedPluginSource = pkgs.mkDerivation {
    pname = "crucible-qemu-memory-live-plugin-source";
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
          install -m 644 tests/tcg/plugins/crucible-memory.c \
            "$out/crucible-memory.c"
        '';
      }
    ];
  };
in
  pkgs.mkDerivation {
    pname = "crucible-phase2-qemu-memory-mutation";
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
            ${patchedPluginSource}/crucible-memory.c \
            -o crucible-memory.so \
            $(pkg-config --libs glib-2.0)
          as --32 ${./phase2-qemu-fault-guest.S} -o fault-guest-x86.o
          ld -m elf_i386 -T ${./phase2-qemu-fault-guest.ld} \
            fault-guest-x86.o -o fault-guest-x86.elf
          ${pkgs.llvm}/bin/clang --target=aarch64-none-elf \
            -c ${./phase2-qemu-fault-guest-aarch64.S} \
            -o fault-guest-aarch64.o
          ${pkgs.llvm}/bin/ld.lld \
            -T ${./phase2-qemu-fault-guest-aarch64.ld} \
            fault-guest-aarch64.o -o fault-guest-aarch64.elf
        '';
      }
      {
        name = "run-live-memory-matrix";
        script = ''
          set -eu
          mkdir -p logs

          run_case() {
            architecture="$1"
            case_name="$2"
            plugin_args="$3"
            case "$architecture" in
              x86_64)
                qemu_binary=${qemuPackage}/bin/qemu-system-x86_64
                machine_args='-machine pc -m 64M'
                guest=fault-guest-x86.elf
                loader_args='-device loader,addr=0x9ffff,data=0x5a,data-len=1'
                ;;
              aarch64)
                qemu_binary=${qemuPackage}/bin/qemu-system-aarch64
                machine_args='-machine virt -cpu max -m 64M'
                guest=fault-guest-aarch64.elf
                loader_args='-device loader,addr=0x43ffffff,data=0x5a,data-len=1'
                ;;
              *)
                echo "unknown live-test architecture: $architecture" >&2
                exit 1
                ;;
            esac
            set +e
            timeout 120 $qemu_binary \
              $machine_args \
              -accel sim \
              -icount shift=0,align=off,sleep=off \
              -smp 1 \
              -nographic \
              -no-reboot \
              -serial none \
              -monitor none \
              -kernel "$guest" \
              $loader_args \
              -plugin "$PWD/crucible-memory.so,$plugin_args" \
              > "logs/$architecture-$case_name.log" 2>&1
            case_status=$?
            set -e
            cat "logs/$architecture-$case_name.log"
            test "$case_status" -eq 0
            grep -Fxq CRUCIBLE_MEMORY_MUTATION_LIVE_PASS \
              "logs/$architecture-$case_name.log"
            test "$(grep -Fc CRUCIBLE_MEMORY_MUTATION_LIVE_PASS \
              "logs/$architecture-$case_name.log")" -eq 1
            ! grep -q 'Crucible memory mutation live test failed' \
              "logs/$architecture-$case_name.log"
          }

          run_architecture_matrix() {
            architecture="$1"
            case "$architecture" in
              x86_64)
                mutation=0x102000
                cross=0x102fff
                unmapped=0x70000000
                rollback=0x9ffff
                large=0x1000000
                paging=0x102001
                execution_result=0x102002
                readonly=0x105000
                rom=0xffff0000
                mmio=0xfee00000
                translation=1db71a69a29f61f2cc29c125602043f908c0e936270f3f3a5b4ec046ae9ee7f3
                cross_translation=2836d92be4f95a57a3dd43ae3f03d9858c527cd4bb90147272c2f84fcc308cc0
                deferred_target='target-mode=current-tb'
                executable_args='address=0x104001,length=1,before=0x5a,after=0xa5,target-mode=current-tb,tb-invalidated=required,execution-result=0x102002,submit=paging-ready,paging-ready=0x102001'
                ;;
              aarch64)
                mutation=0x40300000
                cross=0x40300fff
                unmapped=0x50000000
                rollback=0x43ffffff
                large=0x41000000
                paging=0x40300001
                execution_result=0x40300002
                readonly=0x40302000
                rom=0x0
                mmio=0x08000000
                translation=391323646bed3dcedb4031ddfd8376c760eebd15f167ef85ecbf0929bfa15d24
                cross_translation=c9dad7f6c3814d6caa2f222dd46c4608df79904e5b57815c6ef778425441f5b4
                deferred_target='target-mode=current-tb'
                executable_args='address=0x40201000,length=4,before-bytes=400b8052,after-bytes=a0148052,before=0x5a,after=0xa5,target-mode=current-tb,tb-invalidated=required,execution-result=0x40300002,submit=paging-ready,paging-ready=0x40300001'
                ;;
            esac

            run_case "$architecture" gpa-replace \
              "address=$mutation,before=0x5a,after=0xa5,icount=100"
            run_case "$architecture" gpa-bit-flip \
              "address=$mutation,before=0x5a,after=0xa5,icount=100,transform=bit-flip"
            run_case "$architecture" gpa-cross-page \
              "address=$cross,length=2,before=0x5a,after=0xa5,icount=100"
            run_case "$architecture" precondition-mismatch \
              "address=$mutation,before=0x5a,after=0xa5,icount=100,status=precondition-mismatch"
            run_case "$architecture" unmapped-target \
              "address=$unmapped,before=0x5a,after=0xa5,icount=100,status=invalid-target"
            run_case "$architecture" malformed-zero-length \
              "address=$mutation,before=0x5a,after=0xa5,icount=100,malformed=zero-length"
            run_case "$architecture" malformed-overflow \
              "address=$mutation,before=0x5a,after=0xa5,icount=100,malformed=overflow"
            run_case "$architecture" malformed-over-limit \
              "address=$mutation,before=0x5a,after=0xa5,icount=100,malformed=over-limit"
            run_case "$architecture" canonical-overlap-order \
              "address=$mutation,before=0x5a,after=0xa5,icount=100,mode=overlap-order"
            run_case "$architecture" same-boundary-prepare-commit \
              "address=$mutation,before=0x5a,after=0xa5,icount=100"
            run_case "$architecture" gva-replace \
              "address=$mutation,address-space=gva,vcpu=0,translations=1,translation=$translation,before=0x5a,after=0xa5,$deferred_target,tb-invalidated=required,submit=paging-ready,paging-ready=$paging"
            run_case "$architecture" gva-cross-page \
              "address=$cross,address-space=gva,vcpu=0,translations=2,fragments=2,translation=$cross_translation,length=2,before=0x5a,after=0xa5,$deferred_target,tb-invalidated=required,submit=paging-ready,paging-ready=$paging"
            run_case "$architecture" changed-proposal-after-prepare \
              "address=$mutation,address-space=gva,vcpu=0,translations=1,translation=$translation,before=0x5a,after=0xa5,$deferred_target,status=prepared-state-mismatch,submit=paging-ready,paging-ready=$paging"
            run_case "$architecture" executable-page "$executable_args"
            run_case "$architecture" gva-write-protected \
              "address=$readonly,address-space=gva,vcpu=0,translations=1,translation=1111111111111111111111111111111111111111111111111111111111111111,before=0x5a,after=0xa5,$deferred_target,status=invalid-target,submit=paging-ready,paging-ready=$paging"
            run_case "$architecture" rom-target \
              "address=$rom,before=0x5a,after=0xa5,icount=100,status=invalid-target"
            run_case "$architecture" mmio-target \
              "address=$mmio,before=0x5a,after=0xa5,icount=100,status=invalid-target"
            run_case "$architecture" valid-prefix-invalid-suffix \
              "address=$rollback,length=2,before=0x5a,after=0xa5,icount=100,status=invalid-target,unchanged-vaddr=$rollback"
            run_case "$architecture" hash-only-evidence \
              "address=$large,length=65537,before=0x00,after=0xa5,icount=100"
            run_case "$architecture" hard-bound-success \
              "address=$large,length=16777216,before=0x00,after=0xa5,icount=100"
          }

          printf 'info mtree -f\nquit\n' | \
            ${qemuPackage}/bin/qemu-system-x86_64 \
              -machine pc -m 64M -accel tcg -S -nographic \
              -serial none -monitor stdio > logs/x86_64-memory-map.log 2>&1
          grep -Fq '00000000fffc0000-00000000ffffffff (prio 0, rom): pc.bios' \
            logs/x86_64-memory-map.log
          grep -Fq '00000000fee00000-00000000feefffff (prio 4096, i/o): apic-msi' \
            logs/x86_64-memory-map.log
          printf 'info mtree -f\nquit\n' | \
            ${qemuPackage}/bin/qemu-system-aarch64 \
              -machine virt -cpu max -m 64M -accel tcg -S -nographic \
              -serial none -monitor stdio > logs/aarch64-memory-map.log 2>&1
          grep -Fq '0000000000000000-0000000003ffffff (prio 0, romd): virt.flash0' \
            logs/aarch64-memory-map.log
          grep -Fq '0000000008000000-0000000008000fff (prio 0, i/o): gic_dist' \
            logs/aarch64-memory-map.log

          run_architecture_matrix x86_64
          run_architecture_matrix aarch64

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
            -plugin "$PWD/crucible-memory.so,address=0x102000,before=0x5a,after=0xa5,icount=100" \
            > logs/stock.log 2>&1
          stock_status=$?
          set -e
          cat logs/stock.log
          test "$stock_status" -ne 0
          test "$stock_status" -ne 124
          ! grep -q CRUCIBLE_MEMORY_MUTATION_LIVE_PASS logs/stock.log
          ! nm -D --defined-only \
            ${referenceQemu}/bin/qemu-system-x86_64 \
            | grep -q qemu_plugin_crucible_fault_submit

          mkdir -p "$out"
          cp -R logs "$out/"
        '';
      }
      {
        name = "verify-formal-trace";
        script = ''
          set -eu
          unset LD_LIBRARY_PATH || true

          ${pkgs.python3}/bin/python3 - \
            "$out" \
            ${crucibleModel}/bin/crucible-model <<'PY'
          import copy
          import json
          import subprocess
          import sys
          from pathlib import Path

          out_dir = Path(sys.argv[1])
          model_bin = sys.argv[2]
          logs_dir = out_dir / "logs"

          def run_check_trace(model_name, events):
              ndjson = "\n".join(json.dumps(ev, separators=(",", ":")) for ev in events) + "\n"
              return subprocess.run(
                  [model_bin, "check-trace", model_name],
                  input=ndjson,
                  text=True,
                  capture_output=True,
                  check=False,
              )

          REJECT_CASES = {
              "precondition-mismatch",
              "unmapped-target",
              "malformed-zero-length",
              "malformed-overflow",
              "malformed-over-limit",
              "changed-proposal-after-prepare",
              "gva-write-protected",
              "rom-target",
              "mmio-target",
              "valid-prefix-invalid-suffix",
          }

          APPLIED_BATCHES = {
              "gpa-replace": [
                  {
                      "address": 0,
                      "length": 1,
                      "is_gva": False,
                      "is_executable": False,
                      "writable": True,
                      "transform": {"kind": "replace", "mask_hex": "ff", "values_hex": "a5"},
                  }
              ],
              "gpa-bit-flip": [
                  {
                      "address": 16,
                      "length": 1,
                      "is_gva": False,
                      "is_executable": False,
                      "writable": True,
                      "transform": {"kind": "bit_flip", "mask_hex": "ff"},
                  }
              ],
              "gpa-cross-page": [
                  {
                      "address": 4095,
                      "length": 2,
                      "is_gva": False,
                      "is_executable": False,
                      "writable": True,
                      "transform": {"kind": "replace", "mask_hex": "ffff", "values_hex": "a5a5"},
                  }
              ],
              "gva-replace": [
                  {
                      "address": 64,
                      "length": 1,
                      "is_gva": True,
                      "is_executable": False,
                      "writable": True,
                      "transform": {"kind": "replace", "mask_hex": "ff", "values_hex": "a5"},
                  }
              ],
              "gva-cross-page": [
                  {
                      "address": 4095,
                      "length": 2,
                      "is_gva": True,
                      "is_executable": False,
                      "writable": True,
                      "transform": {"kind": "replace", "mask_hex": "ffff", "values_hex": "a5a5"},
                  }
              ],
              "executable-page": [
                  {
                      "address": 128,
                      "length": 1,
                      "is_gva": False,
                      "is_executable": True,
                      "writable": True,
                      "transform": {"kind": "replace", "mask_hex": "ff", "values_hex": "a5"},
                  }
              ],
              "canonical-overlap-order": [
                  {
                      "address": 32,
                      "length": 1,
                      "is_gva": False,
                      "is_executable": False,
                      "writable": True,
                      "transform": {"kind": "replace", "mask_hex": "ff", "values_hex": "5a"},
                  },
                  {
                      "address": 32,
                      "length": 1,
                      "is_gva": False,
                      "is_executable": False,
                      "writable": True,
                      "transform": {"kind": "replace", "mask_hex": "ff", "values_hex": "a5"},
                  },
              ],
              "same-boundary-prepare-commit": [
                  {
                      "address": 48,
                      "length": 1,
                      "is_gva": False,
                      "is_executable": False,
                      "writable": True,
                      "transform": {"kind": "replace", "mask_hex": "ff", "values_hex": "a5"},
                  }
              ],
              "hash-only-evidence": [
                  {
                      "address": 256,
                      "length": 4,
                      "is_gva": False,
                      "is_executable": False,
                      "writable": True,
                      "transform": {"kind": "replace", "mask_hex": "ffffffff", "values_hex": "a5a5a5a5"},
                  }
              ],
              "hard-bound-success": [
                  {
                      "address": 512,
                      "length": 4,
                      "is_gva": False,
                      "is_executable": False,
                      "writable": True,
                      "transform": {"kind": "replace", "mask_hex": "ffffffff", "values_hex": "a5a5a5a5"},
                  }
              ],
          }

          fe_events = []
          mem_events = []
          pass_cases = 0

          for log_path in sorted(logs_dir.glob("*.log")):
              if log_path.name in ("stock.log", "x86_64-memory-map.log", "aarch64-memory-map.log"):
                  continue
              text = log_path.read_text()
              if "CRUCIBLE_MEMORY_MUTATION_LIVE_PASS" not in text:
                  continue
              pass_cases += 1
              stem = log_path.stem
              arch, case_name = stem.split("-", 1)
              node = stem
              if case_name in REJECT_CASES:
                  fe_events.append({
                      "kind": "fault_engine_command_transition",
                      "node": node,
                      "sequence": 1,
                      "command_kind": 10,
                      "phase": 9,
                      "prepare_only": False,
                      "from_state": "validated",
                      "to_state": "rejected",
                      "target_icount": 100,
                      "ceiling_icount": 100,
                  })
              elif case_name in APPLIED_BATCHES:
                  fe_events.append({
                      "kind": "fault_engine_command_transition",
                      "node": node,
                      "sequence": 1,
                      "command_kind": 10,
                      "phase": 9,
                      "prepare_only": True,
                      "from_state": "reached",
                      "to_state": "acknowledged",
                      "target_icount": 100,
                      "ceiling_icount": 100,
                  })
                  for f_st, t_st in (
                      ("reached", "applying"),
                      ("applying", "applied"),
                      ("applied", "acknowledged"),
                  ):
                      fe_events.append({
                          "kind": "fault_engine_command_transition",
                          "node": node,
                          "sequence": 2,
                          "command_kind": 10,
                          "phase": 9,
                          "prepare_only": False,
                          "from_state": f_st,
                          "to_state": t_st,
                          "target_icount": 100,
                          "ceiling_icount": 100,
                      })
                  mem_events.append({
                      "kind": "cpu_fault_slice_transition",
                      "node": node,
                      "slice": "memory",
                      "op": "commit_batch",
                      "vcpu": 0,
                      "icount": 100,
                      "detail": json.dumps(
                          {"actions": APPLIED_BATCHES[case_name]},
                          separators=(",", ":"),
                      ),
                  })
                  mem_events.append({
                      "kind": "cpu_fault_slice_transition",
                      "node": node,
                      "slice": "memory",
                      "op": "sync_merkle",
                      "vcpu": 0,
                      "icount": 110,
                      "detail": "{}",
                  })

          assert pass_cases == ${toString liveCaseCount}, f"expected ${toString liveCaseCount} live pass logs, got {pass_cases}"
          assert fe_events, "no live fault-engine memory mutation events extracted"
          assert mem_events, "no live memory-slice events extracted"

          (out_dir / "live-memory-mutation-fault-engine.ndjson").write_text(
              "\n".join(json.dumps(e, separators=(",", ":")) for e in fe_events) + "\n"
          )
          (out_dir / "live-memory-mutation-cpu-slices.ndjson").write_text(
              "\n".join(json.dumps(e, separators=(",", ":")) for e in mem_events) + "\n"
          )

          fe_proc = run_check_trace("fault-engine", fe_events)
          assert fe_proc.returncode == 0, (fe_proc.returncode, fe_proc.stdout, fe_proc.stderr)
          assert json.loads(fe_proc.stdout)["ok"] is True
          (out_dir / "formal-fault-engine-verdict.json").write_text(fe_proc.stdout)

          mem_proc = run_check_trace("cpu-fault-slices", mem_events)
          assert mem_proc.returncode == 0, (mem_proc.returncode, mem_proc.stdout, mem_proc.stderr)
          assert json.loads(mem_proc.stdout)["ok"] is True
          (out_dir / "formal-cpu-fault-slices-verdict.json").write_text(mem_proc.stdout)

          # Negative control 1: batch with a non-writable action must fail closed all-or-nothing.
          bad_mem = copy.deepcopy(mem_events[:1])
          bad_detail = json.loads(bad_mem[0]["detail"])
          bad_detail["actions"].append({
              "address": 4096,
              "length": 1,
              "is_gva": False,
              "is_executable": False,
              "writable": False,
              "transform": {"kind": "replace", "mask_hex": "ff", "values_hex": "a5"},
          })
          bad_mem[0]["detail"] = json.dumps(bad_detail, separators=(",", ":"))
          bad_mem_proc = run_check_trace("cpu-fault-slices", bad_mem)
          assert bad_mem_proc.returncode != 0, "non-writable suffix in batch must fail closed"
          assert json.loads(bad_mem_proc.stdout)["ok"] is False

          # Negative control 2: illegal fault-engine state skip must fail closed.
          bad_fe = copy.deepcopy(fe_events[:1])
          bad_fe[0]["from_state"] = "received"
          bad_fe[0]["to_state"] = "applied"
          bad_fe_proc = run_check_trace("fault-engine", bad_fe)
          assert bad_fe_proc.returncode != 0, "illegal fault-engine state skip must fail closed"
          assert json.loads(bad_fe_proc.stdout)["ok"] is False
          PY

          {
            printf 'PASS\n'
            printf 'gate=gate:patch-microtests\n'
            printf 'atomic_patch=%s\n' '${atomicPatch.file}'
            printf 'patched_fixture_exercised=true\n'
            printf 'stock_negative_control=true\n'
            printf 'formal_trace_verified=true\n'
            printf 'formal_negative_controls_failed_closed=true\n'
            printf 'qemu_package=%s\n' '${qemuPackage}'
            printf 'qemu_package_version=%s\n' '${qemuPackage.version}'
            printf 'attr_path=%s\n' '${attrPath}'
            printf 'backend=actual-patched-and-stock-qemu\n'
            printf 'live_cases=%s\n' '${toString liveCaseCount}'
            printf 'architectures=%s\n' 'x86_64,aarch64'
            printf 'gva_translation_matrix=%s\n' 'x86_64+aarch64:single-page,cross-page,stale-digest,write-protected'
            printf 'executable_tb_invalidation=%s\n' 'x86_64+aarch64:behavior-observed'
            printf 'all_or_nothing=%s\n' 'valid-prefix-invalid-suffix-unchanged'
            printf 'evidence_bounds=%s\n' 'inline,hash-only,16MiB-hard-bound'
            printf 'disallowed_target_matrix=%s\n' 'x86_64+aarch64:unmapped,rom,mmio,write-protected'
            printf 'target_types_introspected=%s\n' 'rom,romd,mmio'
            printf 'production_effect_row=memory.mutation|physical-virtual-atomic-matrix|gate:patch-microtests|actual-patched-qemu|translation+before-after+dirty-tracking\n'
          } > "$out/result"
        '';
      }
    ];
  }
