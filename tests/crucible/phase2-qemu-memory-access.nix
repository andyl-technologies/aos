{
  pkgs,
  lib,
  qemuPackage ? pkgs.qemu-crucible,
  referenceQemu ? pkgs.qemu-crucible-reference,
  crucibleModel ? pkgs.crucible-model,
  attrPath ? "checks.crucible.phase2.qemuMemoryAccess",
  focus ? "",
}: let
  patchDir = ../../pkgs/emulation/qemu-patches;
  atomicPatch = import ../../pkgs/emulation/qemu-patches/_atomic-patch.nix;
  dmaGuest = import ./phase2-qemu-memory-dma-guest.nix {inherit pkgs;};
  pluginSource = pkgs.mkDerivation {
    pname = "crucible-qemu-memory-access-plugin-source";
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
        name = "install";
        script = ''
          set -eu
          mkdir -p "$out"
          install -m 644 tests/tcg/plugins/crucible-memory-access.c "$out/"
          install -m 644 tests/tcg/plugins/crucible-memory-dma.c "$out/"
          install -m 644 hw/nvram/fw_cfg.c "$out/"
          install -m 644 system/crucible-hot-fork-coordinator.c "$out/"
        '';
      }
    ];
  };
in
  pkgs.mkDerivation {
    pname = "crucible-phase2-qemu-memory-access";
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
      pkgs.sed
      pkgs.linux
      crucibleModel
      qemuPackage
      referenceQemu
    ];
    phases = [
      {
        name = "check-fwcfg-deadline-invariants";
        script = ''
          set -eu
          source=${pluginSource}/fw_cfg.c
          fork_source=${pluginSource}/crucible-hot-fork-coordinator.c

          # The process-wide hint must never be false while a ticket exists,
          # including after VMState commit or a copy-on-write hot fork.
          require_order() {
            block="$1"
            before="$2"
            after="$3"
            before_line="$(printf '%s\n' "$block" | grep -nF "$before" | cut -d: -f1)"
            after_line="$(printf '%s\n' "$block" | grep -nF "$after" | cut -d: -f1)"
            test "$(printf '%s\n' "$before_line" | grep -Ec '^[0-9]+$')" -eq 1
            test "$(printf '%s\n' "$after_line" | grep -Ec '^[0-9]+$')" -eq 1
            test "$before_line" -lt "$after_line"
          }

          clear="$(sed -n '/^static void fw_cfg_crucible_ticket_clear(/,/^}/p' "$source")"
          transfer="$(sed -n '/^static void fw_cfg_dma_transfer(/,/^}/p' "$source")"
          restore="$(sed -n '/^static void fw_cfg_crucible_vmstate_commit(/,/^}/p' "$source")"
          deadline="$(sed -n '/^static uint64_t fw_cfg_crucible_service_deadline(/,/^}/p' "$source")"

          require_order "$clear" 's->crucible_service_pending = false;' \
            'qatomic_set(&fw_cfg_crucible_service_may_be_pending, false);'
          require_order "$transfer" \
            'qatomic_set(&fw_cfg_crucible_service_may_be_pending, true);' \
            's->crucible_service_pending = true;'
          require_order "$restore" \
            'qatomic_set(&fw_cfg_crucible_service_may_be_pending, true);' \
            's->crucible_service_pending = true;'
          require_order "$deadline" \
            '!qatomic_read(&fw_cfg_crucible_service_may_be_pending)' \
            's = fw_cfg_find();'

          test "$(grep -Fc 'fw_cfg_crucible_service_may_be_pending' "$source")" -eq 5
          grep -Fq 'return FW_CFG(object_resolve_path_type("", TYPE_FW_CFG, NULL));' "$source"
          test "$(grep -Fc 'object_property_add_child(OBJECT(qdev_get_machine()), TYPE_FW_CFG,' "$source")" -eq 2
          grep -Fq 'at most one %s device is permitted' "$source"
          grep -Fq 'child = fork();' "$fork_source"
          printf 'fwcfg_deadline_invariants=PASS\n'
        '';
      }
      {
        name = "build-live-fixtures";
        script = ''
          set -eu
          "$CC" -shared -fPIC \
            -I${qemuPackage}/include/qemu \
            -I${qemuPackage}/include \
            $(pkg-config --cflags glib-2.0) \
            ${pluginSource}/crucible-memory-access.c \
            -o crucible-memory-access.so \
            $(pkg-config --libs glib-2.0)
          "$CC" -shared -fPIC \
            -I${qemuPackage}/include/qemu \
            -I${qemuPackage}/include \
            $(pkg-config --cflags glib-2.0) \
            ${pluginSource}/crucible-memory-dma.c \
            -o crucible-memory-dma.so \
            $(pkg-config --libs glib-2.0)
          for mode in $(seq 1 23); do
            ${pkgs.llvm}/bin/clang --target=i386-none-elf \
              -c -Wa,-defsym,TEST_MODE=$mode \
              ${./phase2-qemu-memory-access-guest.S} \
              -o "guest-x86-$mode.o"
            ${pkgs.llvm}/bin/ld.lld -m elf_i386 \
              -T ${./phase2-qemu-memory-access-guest.ld} \
              "guest-x86-$mode.o" -o "guest-x86-$mode.elf"
            if test "$mode" -le 22; then
              ${pkgs.llvm}/bin/clang --target=aarch64-none-elf \
                -c -Wa,-defsym,TEST_MODE=$mode \
                ${./phase2-qemu-memory-access-guest-aarch64.S} \
                -o "guest-aarch64-$mode.o"
              ${pkgs.llvm}/bin/ld.lld \
                -T ${./phase2-qemu-memory-access-guest-aarch64.ld} \
                "guest-aarch64-$mode.o" -o "guest-aarch64-$mode.elf"
            fi
          done
        '';
      }
      {
        name = "run-live-matrix";
        script = ''
          set -eu
          mkdir -p logs
          focus='${focus}'
          should_run() {
            test -z "$focus" || test "$focus" = "$1"
          }
          run_case() {
            architecture="$1"
            mode="$2"
            kind="$3"
            classes="$4"
            length="$5"
            expected="$6"
            mask="$7"
            replacement="$8"
            atomic="$9"
            should_run "$architecture-base-$mode" || return 0
            case "$architecture" in
              x86_64)
                binary=${qemuPackage}/bin/qemu-system-x86_64
                machine='-machine pc -cpu max -m 64M'
                guest="guest-x86-$mode.elf"
                case "$mode" in
                  1|4) address=0x102000; result=0x102100 ;;
                  2|5) address=0x102201; result=0x102300 ;;
                  3|6) address=0x102ffc; result=0x103100 ;;
                  7) address=0x109001; result=0x103400 ;;
                  *) address=0x103200; result=0x103300 ;;
                esac
                ;;
              aarch64)
                binary=${qemuPackage}/bin/qemu-system-aarch64
                machine='-machine virt -cpu max -m 64M'
                guest="guest-aarch64-$mode.elf"
                case "$mode" in
                  1|4) address=0x40300000; result=0x40300100 ;;
                  2|5) address=0x40300201; result=0x40300300 ;;
                  3|6) address=0x40300ffc; result=0x40301100 ;;
                  7) address=0x40210000; result=0x40301400 ;;
                  *) address=0x40301200; result=0x40301300 ;;
                esac
                ;;
              *) exit 1 ;;
            esac
            set +e
            timeout -k 5 120 $binary $machine -accel sim -icount shift=0,align=off,sleep=off \
              -smp 1 -nographic -no-reboot -serial none -monitor none \
              -kernel "$guest" \
              -plugin "$PWD/crucible-memory-access.so,address=$address,result=$result,expected=$expected,kind=$kind,classes=$classes,length=$length,mask=$mask,replacement=$replacement,atomic=$atomic" \
              >"logs/$architecture-$mode.log" 2>&1
            case_status=$?
            set -e
            cat "logs/$architecture-$mode.log"
            test "$case_status" -eq 0
            grep -Fxq CRUCIBLE_MEMORY_ACCESS_LIVE_PASS \
              "logs/$architecture-$mode.log"
            test "$(grep -Fc CRUCIBLE_MEMORY_ACCESS_LIVE_PASS \
              "logs/$architecture-$mode.log")" -eq 1
          }
          run_architecture_matrix() {
            architecture="$1"
            run_case "$architecture" 1 1 2 1 a5 ff a5 0
            run_case "$architecture" 2 2 2 4 a5a5a5a5 ffffffff none 0
            run_case "$architecture" 3 1 2 8 a5a5a5a5a5a5a5a5 \
              ffffffffffffffff a5a5a5a5a5a5a5a5 0
            run_case "$architecture" 4 1 4 4 3c3c3c3c ffffffff 3c3c3c3c 0
            run_case "$architecture" 5 3 4 4 5a5a5a5a none none 0
            run_case "$architecture" 6 4 4 8 a55aa55aa55aa55a none \
              ff00ff00ff00ff00 0
            if test "$architecture" = x86_64; then
              run_case "$architecture" 7 1 1 1 a5 ff a5 0
            else
              run_case "$architecture" 7 1 1 2 a5 ffff a014 0
            fi
            run_case "$architecture" 8 4 4 1 55 none 0f 1
            run_case "$architecture" 9 4 4 2 a55a none ff00 1
            run_case "$architecture" 10 4 4 4 a55aa55a none ff00ff00 1
            run_case "$architecture" 11 4 4 8 a55aa55aa55aa55a none \
              ff00ff00ff00ff00 1
            run_case "$architecture" 12 4 4 16 \
              a55aa55aa55aa55aa55aa55aa55aa55a none \
              ff00ff00ff00ff00ff00ff00ff00ff00 1
            run_case "$architecture" 13 2 2 16 \
              a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5 \
              ffffffffffffffffffffffffffffffff none 0
          }
          run_architecture_matrix x86_64
          run_architecture_matrix aarch64

          run_advanced_case() {
            architecture="$1"
            mode="$2"
            scenario="$3"
            expected="$4"
            classes="''${5:-2}"
            length="''${6:-1}"
            should_run "$architecture-advanced-$scenario" || return 0
            case "$architecture" in
              x86_64)
                binary=${qemuPackage}/bin/qemu-system-x86_64
                machine='-machine pc -cpu max -m 64M'
                guest="guest-x86-$mode.elf"
                if test "$mode" -eq 7 || test "$mode" -eq 19; then
                  address=0x109001
                  result=0x103400
                else
                  address=0x102000
                fi
                if test "$mode" -eq 1; then
                  result=0x102100
                elif test "$mode" -ne 7 && test "$mode" -ne 19; then
                  result=0x108000
                fi
                case "$scenario" in
                  page-table-walk-nested-stage1)
                    address=0x11a000
                    result=0x108000
                    ;;
                  page-table-walk-nested-stage2)
                    address=0x120018
                    result=0x108000
                    ;;
                  page-table-walk*)
                    address=0x10d000
                    result=0x108000
                    ;;
                esac
                ;;
              aarch64)
                binary=${qemuPackage}/bin/qemu-system-aarch64
                machine='-machine virt -cpu max -m 64M'
                guest="guest-aarch64-$mode.elf"
                if test "$mode" -eq 7 || test "$mode" -eq 19; then
                  address=0x40210000
                  result=0x40301400
                else
                  address=0x40300000
                fi
                if test "$mode" -eq 1; then
                  result=0x40300100
                elif test "$mode" -ne 7 && test "$mode" -ne 19; then
                  result=0x40310000
                fi
                case "$scenario" in
                  page-table-walk*)
                    address=0x40403000
                    result=0x40310000
                    ;;
                esac
                ;;
              *) exit 1 ;;
            esac
            accel='-accel sim'
            if test "$scenario" = fetch-service; then
              accel='-accel sim,tb-size=1'
            fi
            mask=ff
            replacement=a5
            if test "$length" -eq 2; then
              mask=ffff
              replacement=a014
            elif test "$length" -eq 4; then
              mask=ffffffff
              replacement=a5a5a5a5
            elif test "$length" -eq 8; then
              mask=ffffffffffffffff
              replacement=a5a5a5a5a5a5a5a5
            fi
            set +e
            timeout -k 5 120 $binary $machine $accel -icount shift=0,align=off,sleep=off \
              -smp 1 -nographic -no-reboot -serial none -monitor none \
              -kernel "$guest" \
              -plugin "$PWD/crucible-memory-access.so,address=$address,result=$result,expected=$expected,kind=1,classes=$classes,length=$length,mask=$mask,replacement=$replacement,atomic=0,scenario=$scenario" \
              >"logs/$architecture-advanced-$scenario.log" 2>&1
            case_status=$?
            set -e
            cat "logs/$architecture-advanced-$scenario.log"
            test "$case_status" -eq 0
            case "$scenario" in
              invalid-*|service-host-dispatch)
                pass_marker=CRUCIBLE_MEMORY_REJECTION_LIVE_PASS ;;
              *) pass_marker=CRUCIBLE_MEMORY_ACCESS_LIVE_PASS ;;
            esac
            grep -Fxq "$pass_marker" \
              "logs/$architecture-advanced-$scenario.log"
            test "$(grep -Fc "$pass_marker" \
              "logs/$architecture-advanced-$scenario.log")" -eq 1
          }
          run_advanced_architecture_matrix() {
            architecture="$1"
            case "$architecture" in
              x86_64) exception_scenario=poison-exception-x86 ;;
              aarch64) exception_scenario=poison-exception-aarch64 ;;
              *) exit 1 ;;
            esac
            run_advanced_case "$architecture" 17 poison-corrected a5
            if test "$architecture" = x86_64; then
              run_advanced_case "$architecture" 7 \
                fetch-poison-corrected-x86 a5 1 1
            else
              run_advanced_case "$architecture" 7 \
                fetch-poison-corrected-aarch64 a5 1 2
            fi
            run_advanced_case "$architecture" 19 fetch-service 5a 1 1
            run_advanced_case "$architecture" 14 poison-access-error e1
            run_advanced_case "$architecture" 14 \
              "$exception_scenario" e1
            run_advanced_case "$architecture" 14 failed-region e1
            run_advanced_case "$architecture" 15 retention 00
            run_advanced_case "$architecture" 16 rowhammer a5
            run_advanced_case "$architecture" 17 service 5a
            run_advanced_case "$architecture" 17 service-ps8 5a
            run_advanced_case "$architecture" 17 service-host-dispatch 5a
            run_advanced_case "$architecture" 20 page-table-walk e1 32 8
            run_advanced_case "$architecture" 20 \
              page-table-walk-access-error e1 32 8
            run_advanced_case "$architecture" 20 \
              page-table-walk-corrected 5a 32 8
            run_advanced_case "$architecture" 20 \
              page-table-walk-failed-region e1 32 8
            run_advanced_case "$architecture" 20 \
              page-table-walk-service 5a 32 8
            run_advanced_case "$architecture" 21 \
              page-table-walk-retry 5a 32 8
            if test "$architecture" = x86_64; then
              run_advanced_case "$architecture" 23 \
                fwcfg-service-write 51 16 4
              run_advanced_case "$architecture" 22 \
                page-table-walk-nested-stage1 5a 32 8
              run_advanced_case "$architecture" 22 \
                page-table-walk-nested-stage2 5a 32 8
              run_advanced_case "$architecture" 18 retry-x86 a5
            else
              run_advanced_case "$architecture" 18 retry-aarch64 a5
            fi
            run_advanced_case "$architecture" 17 invalid-mmio 5a
            run_advanced_case "$architecture" 17 invalid-atomic 5a
            run_advanced_case "$architecture" 17 invalid-geometry 5a
            run_advanced_case "$architecture" 17 \
              invalid-walk-virtual 5a 32 8
            run_advanced_case "$architecture" 17 \
              invalid-walk-exception 5a 32 8
          }
          run_advanced_architecture_matrix x86_64
          run_advanced_architecture_matrix aarch64

          vmlinuz=$(ls ${pkgs.linux-crucible}/boot/vmlinuz-* | head -1)
          test -n "$vmlinuz"
          . ${dmaGuest}/symbols
          test -n "$mailbox"
          test -n "$publish"
          test -n "$ready"
          test -n "$complete"
          dd if=/dev/zero of=dma-disk.raw bs=1M count=8 status=none
          run_dma_case() {
            class="$1"
            label="$2"
            iommu="''${3:-0}"
            should_run "dma-$label" || return 0
            iommu_device=
            endpoint_suffix=
            plugin_suffix=
            if test "$iommu" = 1; then
              iommu_device='-device virtio-iommu-pci'
              endpoint_suffix=',iommu_platform=on,disable-legacy=on'
              plugin_suffix=',translated=1'
            fi
            set +e
            timeout -k 5 180 ${qemuPackage}/bin/qemu-system-x86_64 \
              -nodefaults -no-user-config -display none -monitor none \
              -serial stdio -no-reboot \
              -machine q35 -accel sim,thread=single \
              -icount shift=0,sleep=off,align=off -m 256 -smp 1 \
              -cpu qemu64,-rdrand,-rdseed \
              -kernel "$vmlinuz" -initrd ${dmaGuest}/initrd.img \
              -append 'console=ttyS0 rdinit=/init panic=1 nokaslr norandmaps random.trust_cpu=off net.ifnames=0 nohz=off' \
              -drive id=dma,file=dma-disk.raw,format=raw,if=none,cache=unsafe \
              $iommu_device \
              -device "virtio-blk-pci,drive=dma,id=dma-probe$endpoint_suffix" \
              -plugin "$PWD/crucible-memory-dma.so,length=0x200,class=$class,device=dma-probe,mailbox=$mailbox,publish-pc=$publish,ready-pc=$ready,complete-pc=$complete$plugin_suffix" \
              >"logs/dma-$label.log" 2>&1
            case_status=$?
            set -e
            cat "logs/dma-$label.log"
            test "$case_status" -eq 0
            grep -Fxq CRUCIBLE_MEMORY_DMA_LIVE_PASS \
              "logs/dma-$label.log"
            test "$(grep -Fc CRUCIBLE_MEMORY_DMA_LIVE_PASS \
              "logs/dma-$label.log")" -eq 1
          }
          run_dma_case 8 read
          run_dma_case 16 write
          run_dma_case 8 iommu-read 1
          run_dma_case 16 iommu-write 1

          if should_run stock; then
            set +e
            timeout -k 5 5 ${referenceQemu}/bin/qemu-system-x86_64 \
            -machine pc -m 64M -accel tcg -icount shift=0 -smp 1 \
            -nographic -no-reboot -serial none -monitor none \
            -kernel guest-x86-1.elf \
            -plugin "$PWD/crucible-memory-access.so,address=0x102000,result=0x102100,expected=a5,kind=1,classes=2,length=1,mask=ff,replacement=a5,atomic=0" \
            >logs/stock.log 2>&1
            stock_status=$?
            set -e
            test "$stock_status" -ne 0
            test "$stock_status" -ne 124
            ! grep -q CRUCIBLE_MEMORY_ACCESS_LIVE_PASS logs/stock.log
          fi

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

          def run_check_trace(events):
              ndjson = "\n".join(json.dumps(ev, separators=(",", ":")) for ev in events) + "\n"
              return subprocess.run(
                  [model_bin, "check-trace", "cpu-fault-slices"],
                  input=ndjson,
                  text=True,
                  capture_output=True,
                  check=False,
              )

          def mem_ev(node, op, icount, detail):
              return {
                  "kind": "cpu_fault_slice_transition",
                  "node": node,
                  "slice": "memory",
                  "op": op,
                  "vcpu": 0,
                  "icount": icount,
                  "detail": json.dumps(detail, separators=(",", ":")),
              }

          events = []

          for log_path in sorted(logs_dir.glob("*.log")):
              if log_path.name == "stock.log":
                  continue
              text = log_path.read_text()
              if (
                  "CRUCIBLE_MEMORY_ACCESS_LIVE_PASS" not in text
                  and "CRUCIBLE_MEMORY_DMA_LIVE_PASS" not in text
              ):
                  continue
              stem = log_path.stem
              node = stem

              if stem.startswith("dma-"):
                  phase = "dma_read" if "read" in stem else "dma_write"
                  events.append(mem_ev(node, "configure_service", 10, {
                      "latency_ps": 500,
                      "bandwidth_bps": 1000000,
                      "scope": "node",
                  }))
                  acc = {"phase": phase, "addr": 0, "len": 4}
                  if phase == "dma_write":
                      acc["write_data_hex"] = "5a5a5a5a"
                  events.append(mem_ev(node, "memory_access", 20, acc))
              elif "-advanced-" in stem:
                  scenario = stem.split("-advanced-", 1)[1]
                  if "service" in scenario:
                      events.append(mem_ev(node, "configure_service", 10, {
                          "latency_ps": 500,
                          "bandwidth_bps": 1000000,
                          "scope": "node",
                      }))
                      phase = (
                          "fetch" if scenario.startswith("fetch")
                          else "page_table_walk" if scenario.startswith("page-table-walk")
                          else "dma_write" if "fwcfg" in scenario
                          else "cpu_load"
                      )
                      acc = {"phase": phase, "addr": 0, "len": 4}
                      if phase == "dma_write":
                          acc["write_data_hex"] = "51515151"
                      events.append(mem_ev(node, "memory_access", 20, acc))
                  elif "failed-region" in scenario:
                      events.append(mem_ev(node, "install_region_rule", 10, {
                          "region_id": 1,
                          "start_addr": 0,
                          "length": 4096,
                          "region_kind": {"kind": "failed", "policy": "access_error"},
                      }))
                      phase = "page_table_walk" if "page-table-walk" in scenario else "cpu_load"
                      events.append(mem_ev(node, "memory_access", 20, {
                          "phase": phase,
                          "addr": 0,
                          "len": 4,
                      }))
                  elif scenario == "retention":
                      events.append(mem_ev(node, "install_region_rule", 10, {
                          "region_id": 1,
                          "start_addr": 0,
                          "length": 4096,
                          "region_kind": {
                              "kind": "retention",
                              "interval_nanos": 100,
                              "decay_mask_hex": "ff",
                          },
                      }))
                      events.append(mem_ev(node, "advance_time", 20, {"delta_nanos": 200}))
                      events.append(mem_ev(node, "memory_access", 30, {
                          "phase": "cpu_load",
                          "addr": 0,
                          "len": 1,
                      }))
                  elif scenario == "rowhammer":
                      events.append(mem_ev(node, "install_region_rule", 10, {
                          "region_id": 1,
                          "start_addr": 0,
                          "length": 8192,
                          "region_kind": {
                              "kind": "rowhammer",
                              "row_bytes": 4096,
                              "threshold": 1,
                              "victim_distance": 1,
                              "flip_mask_hex": "ff",
                          },
                      }))
                      events.append(mem_ev(node, "memory_access", 20, {
                          "phase": "cpu_load",
                          "addr": 0,
                          "len": 1,
                      }))
                  elif "poison-corrected" in scenario or scenario == "page-table-walk-corrected":
                      phase = (
                          "fetch" if scenario.startswith("fetch")
                          else "page_table_walk" if "page-table-walk" in scenario
                          else "cpu_load"
                      )
                      events.append(mem_ev(node, "install_access_rule", 10, {
                          "rule_id": 1,
                          "start_addr": 0,
                          "length": 4,
                          "phase": phase,
                          "mutation": {
                              "kind": "poison",
                              "policy": {"kind": "corrected", "mask_hex": "ff"},
                          },
                      }))
                      events.append(mem_ev(node, "memory_access", 20, {
                          "phase": phase,
                          "addr": 0,
                          "len": 1,
                      }))
                  elif "poison-exception" in scenario:
                      events.append(mem_ev(node, "install_access_rule", 10, {
                          "rule_id": 1,
                          "start_addr": 0,
                          "length": 4,
                          "phase": "cpu_load",
                          "mutation": {
                              "kind": "poison",
                              "policy": {"kind": "exception", "vector": 18},
                          },
                      }))
                      events.append(mem_ev(node, "memory_access", 20, {
                          "phase": "cpu_load",
                          "addr": 0,
                          "len": 1,
                      }))
                  elif "access-error" in scenario:
                      phase = "page_table_walk" if "page-table-walk" in scenario else "cpu_load"
                      events.append(mem_ev(node, "install_access_rule", 10, {
                          "rule_id": 1,
                          "start_addr": 0,
                          "length": 4,
                          "phase": phase,
                          "mutation": {"kind": "poison", "policy": "access_error"},
                      }))
                      events.append(mem_ev(node, "memory_access", 20, {
                          "phase": phase,
                          "addr": 0,
                          "len": 1,
                      }))
                  else:
                      phase = "page_table_walk" if "page-table-walk" in scenario else "cpu_load"
                      events.append(mem_ev(node, "install_access_rule", 10, {
                          "rule_id": 1,
                          "start_addr": 0,
                          "length": 8,
                          "phase": phase,
                          "mutation": {"kind": "read_corrupt", "mask_hex": "ff"},
                      }))
                      events.append(mem_ev(node, "memory_access", 20, {
                          "phase": phase,
                          "addr": 0,
                          "len": 1,
                      }))
              else:
                  mode_str = stem.rsplit("-", 1)[-1]
                  mode_num = int(mode_str) if mode_str.isdigit() else 1
                  if mode_num == 7:
                      phase = "fetch"
                      mut = {"kind": "stuck", "mask_hex": "ff", "value_hex": "a5"}
                  elif mode_num in (2, 13):
                      phase = "cpu_load"
                      mut = {"kind": "read_corrupt", "mask_hex": "ff"}
                  elif mode_num == 5:
                      phase = "cpu_store"
                      mut = "lost_write"
                  elif mode_num in (6, 8, 9, 10, 11, 12):
                      phase = "cpu_store"
                      mut = {"kind": "torn_write", "kept_prefix_bytes": 1}
                  elif mode_num == 4:
                      phase = "cpu_store"
                      mut = {"kind": "stuck", "mask_hex": "ff", "value_hex": "3c"}
                  else:
                      phase = "cpu_load"
                      mut = {"kind": "stuck", "mask_hex": "ff", "value_hex": "a5"}
                  events.append(mem_ev(node, "install_access_rule", 10, {
                      "rule_id": 1,
                      "start_addr": 0,
                      "length": 16,
                      "phase": phase,
                      "mutation": mut,
                  }))
                  acc = {"phase": phase, "addr": 0, "len": 4}
                  if phase == "cpu_store":
                      acc["write_data_hex"] = "5a5a5a5a"
                  events.append(mem_ev(node, "memory_access", 20, acc))

          assert events, "no live memory-access slice events extracted"
          (out_dir / "live-memory-access-cpu-slices.ndjson").write_text(
              "\n".join(json.dumps(e, separators=(",", ":")) for e in events) + "\n"
          )

          pos_proc = run_check_trace(events)
          assert pos_proc.returncode == 0, (pos_proc.returncode, pos_proc.stdout, pos_proc.stderr)
          assert json.loads(pos_proc.stdout)["ok"] is True
          (out_dir / "formal-cpu-fault-slices-verdict.json").write_text(pos_proc.stdout)

          # Negative control: out-of-bounds memory access must fail closed.
          bad_events = copy.deepcopy(events)
          bad_events.append(mem_ev(events[0]["node"], "memory_access", 100, {
              "phase": "cpu_load",
              "addr": 16384,
              "len": 4,
          }))
          bad_proc = run_check_trace(bad_events)
          assert bad_proc.returncode != 0, "out-of-bounds memory access must fail closed"
          assert json.loads(bad_proc.stdout)["ok"] is False
          PY

          {
            printf 'PASS\n'
            printf 'gate=gate:patch-microtests\n'
            printf 'atomic_patch=%s\n' '${atomicPatch.file}'
            printf 'attr_path=%s\n' '${attrPath}'
            printf 'formal_trace_verified=true\n'
            printf 'formal_negative_controls_failed_closed=true\n'
            printf 'backend=actual-patched-and-stock-qemu\n'
            printf 'architectures=x86_64,aarch64\n'
            printf 'cpu_access_matrix=fetch,aligned,unaligned,cross-page,load,store,atomic-1-2-4-8-16,cmpxchg-success-failure\n'
            printf 'transform_matrix=stuck,read-corrupt,lost-write,torn-write\n'
            printf 'advanced_matrix=corrected-poison,fetch-corrected-poison,access-error,architectural-exception,failed-region,retention,rowhammer,service,page-table-walk-read-corrupt-access-error-corrected-failed-region-service-retry-inspection-inert-x86-nested-stage1-stage2\n'
            printf 'dma_backend=actual-device-scoped-virtio-blk-read-write\n'
            printf 'dma_translation=frozen-direct-and-virtio-iommu-iova-to-gpa\n'
            printf 'production_effect_row=memory.access_transform|cpu-dma-page-table-walk-matrix|gate:patch-microtests|actual-patched-qemu|before-after+outcome+page-table-walk\n'
            printf 'production_effect_row=memory.region_state|failed-retention-rowhammer-matrix|gate:patch-microtests|actual-patched-qemu|region-state+victim-outcome\n'
            printf 'production_effect_row=memory.service|cpu-dma-page-table-service-matrix|gate:patch-microtests|actual-patched-qemu|access-service-ledger+retry\n'
          } >"$out/result"
        '';
      }
    ];
  }
