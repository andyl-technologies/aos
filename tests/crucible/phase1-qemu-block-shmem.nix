{
  pkgs,
  lib,
  qemuPackage ? null,
}: let
  patchDir = ../../pkgs/emulation/qemu-patches;
  atomicPatch = import ../../pkgs/emulation/qemu-patches/_atomic-patch.nix;
  microtestSource = builtins.readFile ./phase1-qemu-block-shmem.c;
  qemuSource =
    if qemuPackage == null
    then pkgs.qemu-crucible.src
    else qemuPackage.src;
  qemuVersion =
    if qemuPackage == null
    then pkgs.qemu-crucible.version
    else qemuPackage.version;
  qemuPackageResultLines =
    if qemuPackage == null
    then ''
      qemu_package=standalone-fixture
      qemu_package_version=standalone-fixture
    ''
    else ''
      qemu_package=${qemuPackage}
      qemu_package_version=${qemuPackage.version}
    '';
in
  pkgs.mkDerivation {
    pname = "crucible-phase1-qemu-block-shmem";
    version = "0";
    src = null;

    inherit microtestSource;
    passAsFile = ["microtestSource"];

    buildDeps = [
      pkgs.coreutils
      pkgs.grep
      pkgs.patch
      pkgs.tar
      pkgs.xz
    ];

    phases = [
      {
        name = "run-qemu-block-shmem-microtest";
        script = ''
          set -eu

          fail() {
            echo "FAIL: $*" >&2
            exit 1
          }

          mkdir -p qemu-source
          tar -xf ${qemuSource} -C qemu-source
          cd qemu-source/qemu-${qemuVersion}

          mkdir -p fixture/include/glib
          cat > fixture/include/glib.h <<'GLIB_FIXTURE'
          #ifndef GLIB_H
          #define GLIB_H

          typedef struct GArray GArray;
          typedef struct GByteArray GByteArray;

          #endif
          GLIB_FIXTURE

          cat > stock-block-negative.c <<'STOCK_NEGATIVE'
          #include <stddef.h>
          #include <stdint.h>
          #include "plugins/qemu-plugin.h"

          int main(void)
          {
              (void)qemu_plugin_register_blk_cb;
              return QEMU_PLUGIN_BLK_POLL_PENDING;
          }
          STOCK_NEGATIVE

          if cc -std=c11 -Wall -Werror -I fixture/include -I include -I . \
            -c stock-block-negative.c \
            -o stock-block-negative.o \
            2> stock-block-negative.err
          then
            echo "stock QEMU unexpectedly exposed crucible block shmem symbols" >&2
            exit 1
          fi
          grep -q 'qemu_plugin_register_blk_cb' stock-block-negative.err
          test ! -e block/crucible-shmem.c

          patch --batch --fuzz=0 -p1 < "${patchDir}/${atomicPatch.file}"

          grep -F -q "system_ss.add(files('crucible-shmem.c'))" block/meson.build
          grep -F -q 'block_init(bdrv_crucible_shmem_init)' block/crucible-shmem.c
          grep -q 'qemu_plugin_register_blk_cb' include/plugins/qemu-plugin.h
          grep -q '#define QEMU_PLUGIN_BLK_POLL_PENDING (-2)' include/plugins/qemu-plugin.h
          grep -q 'qemu_co_queue_wait(&s->pending_requests, &s->pending_lock)' \
            block/crucible-shmem.c

          mkdir -p fixture/include/block fixture/include/migration fixture/include/qapi fixture/include/qemu fixture/include/qobject fixture/include/system
          cat > fixture/include/qemu/osdep.h <<'OSDEP_FIXTURE'
          #ifndef QEMU_OSDEP_H
          #define QEMU_OSDEP_H

          #include <errno.h>
          #include <limits.h>
          #include <stdbool.h>
          #include <stddef.h>
          #include <stdint.h>
          #include <stdio.h>
          #include <stdlib.h>
          #include <string.h>

          #define g_autofree
          #define g_assert(condition) do { if (!(condition)) abort(); } while (0)
          #define G_N_ELEMENTS(array) (sizeof(array) / sizeof((array)[0]))
          #define MiB (1024 * 1024)
          #define container_of(pointer, type, member) \
              ((type *)((char *)(pointer) - offsetof(type, member)))

          static inline void *g_malloc(size_t size)
          {
              return malloc(size == 0 ? 1 : size);
          }

          void *fixture_try_malloc(size_t size);

          #define g_try_malloc fixture_try_malloc

          static inline void g_free(void *pointer)
          {
              free(pointer);
          }

          static inline uint16_t lduw_le_p(const uint8_t *data)
          {
              return (uint16_t)data[0] | ((uint16_t)data[1] << 8);
          }

          static inline uint32_t ldl_le_p(const uint8_t *data)
          {
              return (uint32_t)data[0] |
                     ((uint32_t)data[1] << 8) |
                     ((uint32_t)data[2] << 16) |
                     ((uint32_t)data[3] << 24);
          }

          static inline uint64_t ldq_le_p(const uint8_t *data)
          {
              return (uint64_t)ldl_le_p(data) |
                     ((uint64_t)ldl_le_p(data + 4) << 32);
          }

          static inline bool buffer_is_zero(const void *data, size_t len)
          {
              const uint8_t *bytes = data;
              size_t index;
              for (index = 0; index < len; index++) {
                  if (bytes[index] != 0) {
                      return false;
                  }
              }
              return true;
          }

          #endif
          OSDEP_FIXTURE

          cat > fixture/include/qemu/thread.h <<'THREAD_FIXTURE'
          #ifndef QEMU_THREAD_H
          #define QEMU_THREAD_H

          typedef struct QemuMutex {
              int unused;
          } QemuMutex;

          static inline void qemu_mutex_init(QemuMutex *mutex)
          {
              mutex->unused = 0;
          }

          static inline void qemu_mutex_destroy(QemuMutex *mutex)
          {
              (void)mutex;
          }

          static inline void qemu_mutex_lock(QemuMutex *mutex)
          {
              (void)mutex;
          }

          static inline void qemu_mutex_unlock(QemuMutex *mutex)
          {
              (void)mutex;
          }

          #endif
          THREAD_FIXTURE

          cat > fixture/include/qemu/timer.h <<'TIMER_FIXTURE'
          #ifndef QEMU_TIMER_H
          #define QEMU_TIMER_H

          #define QEMU_CLOCK_VIRTUAL 0
          #define PICOSECONDS_PER_NANOSECOND 1000
          #define SCALE_NS 1

          typedef struct QEMUTimer {
              int unused;
          } QEMUTimer;

          typedef void QEMUTimerCB(void *opaque);

          int64_t qemu_clock_get_ns(int clock);
          void qemu_co_sleep_ns(int clock, int64_t duration);

          static inline bool qemu_timer_tcg_ps_enabled(void)
          {
              return false;
          }

          static inline __int128 qemu_clock_get_ps_wide(int clock)
          {
              return (__int128)qemu_clock_get_ns(clock) *
                     PICOSECONDS_PER_NANOSECOND;
          }

          static inline bool qemu_time_split_ps(__int128 ps, int64_t *ns,
                                                uint16_t *phase_ps)
          {
              *ns = (int64_t)(ps / PICOSECONDS_PER_NANOSECOND);
              *phase_ps = (uint16_t)(ps % PICOSECONDS_PER_NANOSECOND);
              return true;
          }

          static inline bool qemu_time_join_ps(int64_t ns, uint16_t phase_ps,
                                               __int128 *ps)
          {
              *ps = (__int128)ns * PICOSECONDS_PER_NANOSECOND + phase_ps;
              return true;
          }

          static inline void timer_mod_ps_wide(QEMUTimer *timer,
                                               __int128 expire_ps)
          {
              (void)timer;
              (void)expire_ps;
          }

          static inline void timer_del(QEMUTimer *timer)
          {
              (void)timer;
          }

          #endif
          TIMER_FIXTURE

          cat > fixture/include/qemu/plugin.h <<'PLUGIN_FIXTURE'
          #ifndef QEMU_PLUGIN_INTERNAL_H
          #define QEMU_PLUGIN_INTERNAL_H

          static inline void qemu_plugin_crucible_exact_boundary_enter(void)
          {
          }

          static inline void qemu_plugin_crucible_exact_boundary_leave(void)
          {
          }

          static inline bool qemu_plugin_crucible_vmstop_pending(void)
          {
              return false;
          }

          #endif
          PLUGIN_FIXTURE

          cat > fixture/include/migration/qemu-file.h <<'QEMU_FILE_FIXTURE'
          #ifndef MIGRATION_QEMU_FILE_H
          #define MIGRATION_QEMU_FILE_H

          #include "migration/vmstate.h"

          #endif
          QEMU_FILE_FIXTURE

          cat > fixture/include/migration/vmstate.h <<'VMSTATE_FIXTURE'
          #ifndef MIGRATION_VMSTATE_H
          #define MIGRATION_VMSTATE_H

          typedef void VMStateIf;
          typedef void JSONWriter;
          typedef struct Error Error;
          typedef struct QEMUFile {
              uint8_t *data;
              size_t capacity;
              size_t position;
              int error;
          } QEMUFile;
          typedef struct VMStateField VMStateField;
          typedef struct CrucibleFingerprintProjection {
              const char *schema;
              uint32_t version;
              bool (*save)(QEMUFile *file, const void *opaque, Error **errp);
          } CrucibleFingerprintProjection;
          typedef struct VMStateInfo {
              const char *name;
              int (*get)(QEMUFile *file, void *opaque, size_t size,
                         const VMStateField *field);
              int (*put)(QEMUFile *file, void *opaque, size_t size,
                         const VMStateField *field, JSONWriter *vmdesc);
          } VMStateInfo;
          struct VMStateField {
              const char *name;
              int version_id;
              size_t size;
              const VMStateInfo *info;
              unsigned int flags;
              size_t offset;
          };
          typedef struct VMStateDescription {
              const char *name;
              int version_id;
              int minimum_version_id;
              int (*pre_load)(void *opaque);
              int (*post_load)(void *opaque, int version_id);
              int (*pre_save)(void *opaque);
              const CrucibleFingerprintProjection *crucible_fingerprint_projection;
              const VMStateField *fields;
          } VMStateDescription;

          #define VMS_SINGLE 1

          #define VMSTATE_UINT64(field, state) { 0 }
          #define VMSTATE_UINT32(field, state) { 0 }
          #define VMSTATE_UINT16(field, state) { 0 }
          #define VMSTATE_INT64(field, state) { 0 }
          #define VMSTATE_UINT8(field, state) { 0 }
          #define VMSTATE_END_OF_LIST() { 0 }

          uint32_t qemu_get_be32(QEMUFile *file);
          size_t qemu_get_buffer(QEMUFile *file, uint8_t *data, size_t len);
          void qemu_put_be64(QEMUFile *file, uint64_t value);
          void qemu_put_be32(QEMUFile *file, uint32_t value);
          static inline void qemu_put_be16(QEMUFile *file, unsigned int value)
          {
              (void)file;
              (void)value;
          }
          void qemu_put_byte(QEMUFile *file, int value);
          void qemu_put_buffer(QEMUFile *file, const uint8_t *data,
                               size_t len);
          int qemu_file_get_error(QEMUFile *file);

          static inline int vmstate_register_any(
              VMStateIf *obj, const VMStateDescription *description,
              void *opaque)
          {
              (void)obj;
              (void)description;
              (void)opaque;
              return 0;
          }

          static inline void vmstate_unregister(
              VMStateIf *obj, const VMStateDescription *description,
              void *opaque)
          {
              (void)obj;
              (void)description;
              (void)opaque;
          }

          #endif
          VMSTATE_FIXTURE

          cat > fixture/include/system/crucible-plugin-wake.h <<'WAKE_FIXTURE'
          #ifndef SYSTEM_CRUCIBLE_PLUGIN_WAKE_H
          #define SYSTEM_CRUCIBLE_PLUGIN_WAKE_H

          typedef struct Notifier Notifier;
          struct Notifier {
              void (*notify)(Notifier *notifier, void *data);
          };

          typedef enum QemuPluginWakeEvent {
              QEMU_PLUGIN_WAKE_EVENT_DRAINED,
              QEMU_PLUGIN_WAKE_EVENT_FAILED,
          } QemuPluginWakeEvent;

          static inline void qemu_plugin_wake_notifier_add(Notifier *notifier)
          {
              (void)notifier;
          }

          static inline void qemu_plugin_wake_notifier_remove(Notifier *notifier)
          {
              (void)notifier;
          }

          #endif
          WAKE_FIXTURE

          cat > fixture/include/qemu/cutils.h <<'CUTILS_FIXTURE'
          #ifndef QEMU_CUTILS_H
          #define QEMU_CUTILS_H

          void pstrcpy(char *dst, int dst_size, const char *src);

          #endif
          CUTILS_FIXTURE

          cat > fixture/include/qapi/error.h <<'ERROR_FIXTURE'
          #ifndef QAPI_ERROR_H
          #define QAPI_ERROR_H

          typedef struct Error {
              const char *message;
          } Error;

          static Error *error_abort;

          static inline void error_setg(Error **errp, const char *message)
          {
              static Error error;
              error.message = message;
              if (errp != 0) {
                  *errp = &error;
              }
          }

          #endif
          ERROR_FIXTURE

          cat > fixture/include/qobject/qdict.h <<'QDICT_FIXTURE'
          #ifndef QOBJECT_QDICT_H
          #define QOBJECT_QDICT_H

          #include <stdbool.h>
          #include <stdint.h>

          typedef struct QDict {
              bool has_size;
              uint64_t size;
          } QDict;

          #endif
          QDICT_FIXTURE

          cat > fixture/include/qemu/coroutine.h <<'COROUTINE_FIXTURE'
          #ifndef QEMU_COROUTINE_H
          #define QEMU_COROUTINE_H

          #define coroutine_fn

          typedef struct CoQueue {
              int unused;
          } CoQueue;
          typedef struct QemuCoSleep {
              int unused;
          } QemuCoSleep;
          typedef struct QemuMutex QemuMutex;

          void *qemu_coroutine_self(void);
          void qemu_coroutine_yield(void);
          static inline void qemu_co_sleep(QemuCoSleep *sleep)
          {
              (void)sleep;
          }
          static inline void qemu_co_sleep_wake(QemuCoSleep *sleep)
          {
              (void)sleep;
          }
          void fixture_co_queue_init(CoQueue *queue);
          bool fixture_co_queue_empty(const CoQueue *queue);
          void fixture_co_queue_wait(CoQueue *queue, QemuMutex *mutex);
          void fixture_co_enter_all(CoQueue *queue, void *lockable);

          #define qemu_co_queue_init fixture_co_queue_init
          #define qemu_co_queue_empty fixture_co_queue_empty
          #define qemu_co_queue_wait fixture_co_queue_wait
          #define qemu_co_enter_all fixture_co_enter_all

          #endif
          COROUTINE_FIXTURE

          cat > fixture/include/qemu/iov.h <<'IOV_FIXTURE'
          #ifndef QEMU_IOV_H
          #define QEMU_IOV_H

          #include <stddef.h>
          #include <stdint.h>

          typedef struct QEMUIOVector {
              uint8_t *base;
              size_t size;
          } QEMUIOVector;

          void qemu_iovec_to_buf(const QEMUIOVector *qiov, size_t offset,
                                 void *buf, size_t bytes);
          void qemu_iovec_from_buf(QEMUIOVector *qiov, size_t offset,
                                   const void *buf, size_t bytes);

          #endif
          IOV_FIXTURE

          cat > fixture/include/qemu/module.h <<'MODULE_FIXTURE'
          #ifndef QEMU_MODULE_H
          #define QEMU_MODULE_H

          #define block_init(function) \
              static void (*function##_fixture_ref)(void) __attribute__((unused)) = function

          #endif
          MODULE_FIXTURE

          cat > fixture/include/qemu/option.h <<'OPTION_FIXTURE'
          #ifndef QEMU_OPTION_H
          #define QEMU_OPTION_H

          #include <stdint.h>
          #include <stdlib.h>

          #define BLOCK_OPT_SIZE "size"
          #define QEMU_OPT_SIZE 1
          #define QTAILQ_HEAD_INITIALIZER(head) 0

          typedef struct QemuOptDesc {
              const char *name;
              int type;
              const char *help;
          } QemuOptDesc;

          typedef struct QemuOptsList {
              const char *name;
              int head;
              QemuOptDesc desc[4];
          } QemuOptsList;

          typedef struct QemuOpts {
              uint64_t size;
          } QemuOpts;

          static inline QemuOpts *qemu_opts_create(QemuOptsList *list,
                                                   const char *id,
                                                   int fail_if_exists,
                                                   Error **errp)
          {
              (void)list;
              (void)id;
              (void)fail_if_exists;
              (void)errp;
              return calloc(1, sizeof(QemuOpts));
          }

          static inline void qemu_opts_absorb_qdict(QemuOpts *opts,
                                                    QDict *options,
                                                    Error **errp)
          {
              (void)errp;
              if (options != 0 && options->has_size) {
                  opts->size = options->size;
              }
          }

          static inline uint64_t qemu_opt_get_size(QemuOpts *opts,
                                                   const char *name,
                                                   uint64_t default_value)
          {
              (void)name;
              return opts->size == 0 ? default_value : opts->size;
          }

          static inline void qemu_opts_del(QemuOpts *opts)
          {
              free(opts);
          }

          #endif
          OPTION_FIXTURE

          cat > fixture/include/qemu/aio.h <<'AIO_FIXTURE'
          #ifndef QEMU_AIO_H
          #define QEMU_AIO_H

          #include "qemu/timer.h"

          typedef struct AioContext {
              int unused;
          } AioContext;

          void aio_co_schedule(AioContext *ctx, void *co);

          static inline AioContext *qemu_get_current_aio_context(void)
          {
              return NULL;
          }

          static inline void aio_timer_init(AioContext *ctx, QEMUTimer *timer,
                                            int clock, int scale,
                                            QEMUTimerCB *cb, void *opaque)
          {
              (void)ctx;
              (void)timer;
              (void)clock;
              (void)scale;
              (void)cb;
              (void)opaque;
          }

          #endif
          AIO_FIXTURE
          cp fixture/include/qemu/aio.h fixture/include/block/aio.h

          cat > fixture/include/block/block-io.h <<'BLOCK_IO_FIXTURE'
          #ifndef BLOCK_BLOCK_IO_H
          #define BLOCK_BLOCK_IO_H
          #endif
          BLOCK_IO_FIXTURE

          cat > fixture/include/block/block_int.h <<'BLOCK_INT_FIXTURE'
          #ifndef BLOCK_BLOCK_INT_H
          #define BLOCK_BLOCK_INT_H

          #include <stddef.h>
          #include <stdint.h>

          #include "block/aio.h"

          #define GRAPH_RDLOCK
          #define BDRV_CRUCIBLE_HOT_FORK_SOURCE_EXTERNAL_SHARED 1

          typedef unsigned int BdrvRequestFlags;

          typedef struct BlockDriverState {
              void *opaque;
              struct {
                  uint32_t request_alignment;
                  uint32_t max_transfer;
                  uint32_t opt_transfer;
              } bl;
              char exact_filename[128];
          } BlockDriverState;

          typedef struct BlockDriver {
              const char *format_name;
              const char *protocol_name;
              size_t instance_size;
              int bdrv_crucible_hot_fork_source_disposition;
              int (*bdrv_open)(BlockDriverState *bs, QDict *options,
                                int flags, Error **errp);
              void (*bdrv_close)(BlockDriverState *bs);
              int64_t (*bdrv_co_getlength)(BlockDriverState *bs);
              int (*bdrv_co_preadv)(BlockDriverState *bs, int64_t offset,
                                    int64_t bytes, QEMUIOVector *qiov,
                                    BdrvRequestFlags flags);
              int (*bdrv_co_pwritev)(BlockDriverState *bs, int64_t offset,
                                     int64_t bytes, QEMUIOVector *qiov,
                                     BdrvRequestFlags flags);
              int (*bdrv_co_flush_to_disk)(BlockDriverState *bs);
              int (*bdrv_co_pdiscard)(BlockDriverState *bs, int64_t offset,
                                      int64_t bytes);
              void (*bdrv_refresh_limits)(BlockDriverState *bs, Error **errp);
              void (*bdrv_refresh_filename)(BlockDriverState *bs);
              bool (*bdrv_guest_completion_dropped)(BlockDriverState *bs,
                                                     int error);
          } BlockDriver;

          AioContext *bdrv_get_aio_context(BlockDriverState *bs);
          void bdrv_notify_topology_change(BlockDriverState *bs);
          void bdrv_register(BlockDriver *driver);

          #endif
          BLOCK_INT_FIXTURE

          cp "$microtestSourcePath" phase1-qemu-block-shmem.c
          cc -std=c11 -O2 -Wall -Wextra -Werror -Wno-unused-parameter -DCONFIG_PLUGIN \
            -I fixture/include \
            -I include \
            -I . \
            phase1-qemu-block-shmem.c \
            -o phase1-qemu-block-shmem

          mkdir -p "$out"
          ./phase1-qemu-block-shmem > "$out/qemu-block-shmem-microtest"
          grep -q '^PASS$' "$out/qemu-block-shmem-microtest"
          grep -q '^block_driver_registered=true$' "$out/qemu-block-shmem-microtest"
          grep -q '^plugin_callback_registration_exercised=true$' "$out/qemu-block-shmem-microtest"
          grep -q '^read_payload_round_trip=true$' "$out/qemu-block-shmem-microtest"
          grep -q '^write_submit_payload_captured=true$' "$out/qemu-block-shmem-microtest"
          grep -q '^flush_zero_length_success=true$' "$out/qemu-block-shmem-microtest"
          grep -q '^zero_length_success_distinct_from_pending=true$' "$out/qemu-block-shmem-microtest"
          grep -q '^pending_sentinel=-2$' "$out/qemu-block-shmem-microtest"
          grep -q '^poll_sleep_cadence_scheduled=true$' "$out/qemu-block-shmem-microtest"
          grep -q '^poll_sleep_cadence_yielded=true$' "$out/qemu-block-shmem-microtest"
          grep -q '^deterministic_completion_offsets=true$' "$out/qemu-block-shmem-microtest"
          grep -q '^error_completion_fails_closed=true$' "$out/qemu-block-shmem-microtest"
          grep -q '^oversized_completion_fails_closed=true$' "$out/qemu-block-shmem-microtest"
          grep -q '^range_checks_fail_closed=true$' "$out/qemu-block-shmem-microtest"
          grep -q '^stock_negative_control_block_symbols_absent=true$' "$out/qemu-block-shmem-microtest"
          grep -q '^typed_error_errno_mapping_exact=true$' "$out/qemu-block-shmem-microtest"
          grep -q '^typed_error_out_of_range_fails_closed=true$' "$out/qemu-block-shmem-microtest"
          grep -q '^discard_payload_free=true$' "$out/qemu-block-shmem-microtest"
          grep -q '^discard_range_checks_fail_closed=true$' "$out/qemu-block-shmem-microtest"
          grep -q '^transport_reset_transactional=true$' "$out/qemu-block-shmem-microtest"
          grep -q '^transport_reset_recovery_exact=true$' "$out/qemu-block-shmem-microtest"
          grep -q '^transport_reset_reserved_rejected=true$' "$out/qemu-block-shmem-microtest"
          grep -q '^transport_reset_topology_notified=true$' "$out/qemu-block-shmem-microtest"
          grep -q '^transport_reset_commit_rejection_transactional=true$' "$out/qemu-block-shmem-microtest"
          grep -q '^transport_reset_vmstate_paired=true$' "$out/qemu-block-shmem-microtest"
          grep -q '^transport_reset_vmstate_oversize_rejected_preallocation=true$' "$out/qemu-block-shmem-microtest"
          grep -q '^transport_reset_error_range_exact=true$' "$out/qemu-block-shmem-microtest"
          grep -q '^transport_reset_preserve_retry_admitted=true$' "$out/qemu-block-shmem-microtest"
          grep -q '^transport_reset_drop_sentinel_exact=true$' "$out/qemu-block-shmem-microtest"

          cp stock-block-negative.err "$out/stock-negative-control.err"
          cp block/crucible-shmem.c "$out/crucible-shmem.c.patched"
          cp include/plugins/qemu-plugin.h "$out/qemu-plugin.h.patched"
          cp block/meson.build "$out/block-meson.build.patched"

          cat > "$out/result" <<'RESULT'
          PASS
          gate=gate:patch-microtests
          atomic_patch=${atomicPatch.file}
          patched_fixture_exercised=true
          stock_negative_control=true
          ${qemuPackageResultLines}
          block_driver_fixture_includes_patched_source=true
          block_shmem_driver_registered=true
          block_shmem_driver_scope=system-emulator-only
          block_shmem_callback_registration_exercised=true
          deterministic_completion_microtest=true
          bounded_poll_cadence_microtest=true
          zero_length_success_distinct_from_pending=true
          pending_sentinel=-2
          typed_error_errno_mapping_exact=true
          discard_payload_free=true
          discard_range_checks_fail_closed=true
          transport_reset_transactional=true
          transport_reset_recovery_exact=true
          transport_reset_reserved_rejected=true
          transport_reset_topology_notified=true
          transport_reset_commit_rejection_transactional=true
          transport_reset_vmstate_paired=true
          transport_reset_vmstate_oversize_rejected_preallocation=true
          transport_reset_error_range_exact=true
          transport_reset_preserve_retry_admitted=true
          transport_reset_drop_sentinel_exact=true
          apply_clean_patch_fuzz=0
          RESULT
        '';
      }
    ];
  }
