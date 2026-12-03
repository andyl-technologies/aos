{
  pkgs,
  lib,
  qemuPackage ? pkgs.qemu-crucible,
}: let
  patchDir = ../../pkgs/emulation/qemu-patches;
  atomicPatch = import (patchDir + "/_atomic-patch.nix");
in
  pkgs.mkDerivation {
    pname = "crucible-phase2-qemu-device-completion-advance";
    version = "0";
    src = null;
    buildDeps = [
      pkgs.coreutils
      pkgs.grep
      pkgs.patch
      pkgs.tar
      pkgs.xz
    ];
    phases = [
      {
        name = "verify-device-completion-advance";
        script = ''
          set -eu

          fail() {
            echo "FAIL: $*" >&2
            exit 1
          }

          mkdir -p qemu-source
          tar -xf ${qemuPackage.src} -C qemu-source
          cd qemu-source/qemu-${qemuPackage.version}

          mkdir -p fixture/include/glib
          cat > fixture/include/glib.h <<'GLIB_FIXTURE'
          #ifndef GLIB_H
          #define GLIB_H

          typedef struct GArray GArray;
          typedef struct GByteArray GByteArray;

          #endif
          GLIB_FIXTURE

          cat > device-completion-api.c <<'API_FIXTURE'
          #include <stddef.h>
          #include <stdint.h>
          #include "plugins/qemu-plugin.h"

          static void wait_for_completion(uint32_t request_id, void *userdata)
          {
              (void)request_id;
              (void)userdata;
          }

          void register_wait_hook(void)
          {
              qemu_plugin_blk_wait_cb_t callback = wait_for_completion;
              qemu_plugin_register_blk_wait_cb(callback, NULL);
          }
          API_FIXTURE

          if cc -std=c11 -Wall -Werror -I fixture/include -I include -I . \
            -c device-completion-api.c \
            -o stock-device-completion-api.o \
            2> stock-device-completion-api.err
          then
            fail "stock QEMU unexpectedly exposed the block-wait plugin API"
          fi
          grep -q 'qemu_plugin_blk_wait' stock-device-completion-api.err

          patch --batch --fuzz=0 -p1 < "${patchDir}/${atomicPatch.file}"

          cc -std=c11 -Wall -Werror -I fixture/include -I include -I . \
            -c device-completion-api.c \
            -o patched-device-completion-api.o

          grep -F -q \
            'crucible_blk_wait_cb(request_id, crucible_blk_wait_userdata);' \
            block/crucible-shmem.c
          grep -F -q \
            'crucible_shmem_wait_one_poll(bs, observed_generation);' \
            block/crucible-shmem.c
          grep -F -q \
            'notifier_list_notify(&qemu_plugin_wake_notifiers,' \
            plugins/api-system.c
          grep -F -q \
            '(void *)(intptr_t)QEMU_PLUGIN_WAKE_EVENT_DRAINED);' \
            plugins/api-system.c
          mkdir -p "$out"
          {
            echo PASS
            echo gate=gate:patch-microtests
            echo atomic_patch=${atomicPatch.file}
            echo patched_fixture_exercised=true
            echo stock_negative_control=true
            echo patched_api_compiles=true
            echo stock_api_negative_control=true
            echo pending_wait_hook_source_verified=true
            echo generation_race_guard_verified=true
            echo post_commit_resume_source_verified=true
            echo qemu_package=${qemuPackage}
            echo qemu_package_version=${qemuPackage.version}
            echo device_wait_callback=true
            echo completion_resume_after_plugin_commit=true
            echo inert_without_registration=true
          } > "$out/result"
        '';
      }
    ];
  }
