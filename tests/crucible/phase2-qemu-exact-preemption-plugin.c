/*
 * Exact inter-retirement preemption and pending-command migration witness.
 *
 * Copyright (c) Andyl, Inc.
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <qemu/qemu-plugin.h>

QEMU_PLUGIN_EXPORT int qemu_plugin_version = QEMU_PLUGIN_VERSION;

static int submitted;
static int snapshot_source;
static int snapshot_destination;
static int interrupt_mode;
static int advance_requested;
static int control_requested;
static uint64_t logical_grant = 50;
static uint64_t expected_target_tick = 50;

static int expect_rejection(const char *name, uint64_t at_tick,
                            uint64_t deadline_tick, uint64_t ceiling_tick,
                            unsigned int kind, uint32_t arg0, uint32_t arg1,
                            uint32_t arg2, int expected)
{
    int rc = qemu_plugin_inject_preemption(at_tick, deadline_tick,
                                           ceiling_tick, kind, arg0, arg1,
                                           arg2);

    fprintf(stderr, "PREEMPTION_REJECT name=%s rc=%d raw=%" PRIu64
            " tick=%" PRId64 "\n", name, rc, qemu_plugin_icount_raw(),
            qemu_plugin_sim_tick_observed());
    fflush(stderr);
    if (rc != expected) {
        qemu_plugin_request_shutdown(36);
        return -1;
    }
    return 0;
}

static int check_rejections(uint64_t target)
{
    return expect_rejection("before-deadline", target - 1, target, target,
                            QEMU_PLUGIN_PREEMPTION_KIND_VCPU_SWITCH,
                            0, 1, 0, -2) ||
           expect_rejection("beyond-ceiling", target + 1, target, target,
                            QEMU_PLUGIN_PREEMPTION_KIND_VCPU_SWITCH,
                            0, 1, 0, -2) ||
           expect_rejection("invalid-window", target, target + 1, target,
                            QEMU_PLUGIN_PREEMPTION_KIND_VCPU_SWITCH,
                            0, 1, 0, -2) ||
           expect_rejection("unpublished-ceiling", target, target, target + 1,
                            QEMU_PLUGIN_PREEMPTION_KIND_VCPU_SWITCH,
                            0, 1, 0, -2) ||
           expect_rejection("invalid-kind", target, target, target, 99,
                            0, 1, 0, -6) ||
           expect_rejection("invalid-switch", target, target, target,
                            QEMU_PLUGIN_PREEMPTION_KIND_VCPU_SWITCH,
                            0, 0, 0, -4) ||
           expect_rejection("invalid-interrupt", target, target, target,
                            QEMU_PLUGIN_PREEMPTION_KIND_INTERRUPT_AT,
                            1, 256, 0, -5);
}

static void submit_and_pause(void)
{
    unsigned int kind = interrupt_mode ?
        QEMU_PLUGIN_PREEMPTION_KIND_INTERRUPT_AT :
        QEMU_PLUGIN_PREEMPTION_KIND_VCPU_SWITCH;
    uint32_t arg0 = interrupt_mode ? 1 : 0;
    uint32_t arg1 = interrupt_mode ? 32 : 1;
    uint64_t target = expected_target_tick;
    int rc;

    if (check_rejections(target)) {
        return;
    }
    if (snapshot_source &&
        expect_rejection("past-current", 6, 6, target,
                         QEMU_PLUGIN_PREEMPTION_KIND_VCPU_SWITCH,
                         0, 1, 0, -2)) {
        return;
    }
    rc = qemu_plugin_inject_preemption(target, target, target, kind,
                                       arg0, arg1, 0);
    fprintf(stderr, "PREEMPTION_SUBMIT rc=%d raw=%" PRIu64
            " tick=%" PRId64 "\n", rc, qemu_plugin_icount_raw(),
            qemu_plugin_sim_tick_observed());
    fflush(stderr);
    if (rc != 0) {
        qemu_plugin_request_shutdown(31);
        return;
    }
    if (expect_rejection("duplicate-pending", target, target, target, kind,
                         arg0, arg1, 0, -3)) {
        return;
    }
    if (snapshot_source) {
        rc = qemu_plugin_request_vmstop();
        fprintf(stderr, "PREEMPTION_VMSTOP rc=%d raw=%" PRIu64
                " tick=%" PRId64 "\n", rc, qemu_plugin_icount_raw(),
                qemu_plugin_sim_tick_observed());
        fflush(stderr);
        if (rc != 0) {
            qemu_plugin_request_shutdown(33);
        }
    }
}

static void advance_complete(int status, int64_t time, void *opaque)
{
    fprintf(stderr, "PREEMPTION_ADVANCE status=%d time=%" PRId64
            " raw=%" PRIu64 " tick=%" PRId64 "\n", status, time,
            qemu_plugin_icount_raw(), qemu_plugin_sim_tick_observed());
    fflush(stderr);
    if (status != 0 || time != 7 || qemu_plugin_icount_raw() != 0 ||
        qemu_plugin_sim_tick_observed() != 7) {
        qemu_plugin_request_shutdown(34);
    } else {
        logical_grant = 57;
        expected_target_tick = 57;
        submit_and_pause();
    }
}

static uint64_t raw_ceiling(void *opaque)
{
    if (snapshot_source) {
        if (!advance_requested) {
            advance_requested = 1;
            int rc = qemu_plugin_advance_time_ticks(7);
            fprintf(stderr, "PREEMPTION_QUEUE_ADVANCE rc=%d\n", rc);
            fflush(stderr);
            if (rc != 0) {
                qemu_plugin_request_shutdown(35);
            }
        }
        return 0;
    }
    if (!submitted && !snapshot_destination) {
        submitted = 1;
        submit_and_pause();
    }
    return 1;
}

static uint64_t logical_ceiling(void *opaque)
{
    return logical_grant;
}

static void publish(uint64_t raw, void *opaque)
{
    fprintf(stderr, "PREEMPTION_PUBLISH raw=%" PRIu64 " tick=%" PRId64 "\n",
            raw, qemu_plugin_sim_tick_observed());
    fflush(stderr);
    if (interrupt_mode && !control_requested &&
        qemu_plugin_sim_tick_observed() == (int64_t)expected_target_tick) {
        int rc;

        control_requested = 1;
        rc = qemu_plugin_request_control_boundary();
        fprintf(stderr, "PREEMPTION_CONTROL_REQUEST rc=%d\n", rc);
        fflush(stderr);
        if (rc != 0) {
            qemu_plugin_request_shutdown(37);
        }
    }
}

static void publish_settled(uint64_t raw, uint64_t settled_ceiling,
                            void *opaque)
{
    (void)settled_ceiling;
    publish(raw, opaque);
}

static uint64_t exact_event(void *opaque)
{
    (void)opaque;
    return UINT64_MAX;
}

static void control_boundary(unsigned int vcpu, uint64_t raw, void *opaque)
{
    int64_t tick = qemu_plugin_sim_tick_observed();
    int rc = qemu_plugin_request_vmstop();

    fprintf(stderr, "PREEMPTION_INTERRUPT_BOUNDARY vcpu=%u raw=%" PRIu64
            " tick=%" PRId64 " vmstop=%d\n", vcpu, raw, tick, rc);
    fflush(stderr);
    if (tick != (int64_t)expected_target_tick || raw != 1 || rc != 0) {
        qemu_plugin_request_shutdown(38);
    }
}

static void handoff(unsigned int from, unsigned int to, uint64_t quantum,
                    uint64_t retired, void *opaque)
{
    int64_t tick = qemu_plugin_sim_tick_observed();
    uint64_t raw = qemu_plugin_icount_raw();

    fprintf(stderr, "PREEMPTION_HANDOFF from=%u to=%u raw=%" PRIu64
            " tick=%" PRId64 " retired=%" PRIu64 "\n",
            from, to, raw, tick, retired);
    fflush(stderr);
    qemu_plugin_request_shutdown(from == 0 && to == 1 && raw == 1 &&
                                 tick == (int64_t)expected_target_tick &&
                                 retired == 1 ? 0 : 32);
}

QEMU_PLUGIN_EXPORT int qemu_plugin_install(qemu_plugin_id_t id,
                                            const qemu_info_t *info,
                                            int argc, char **argv)
{
    for (int index = 0; index < argc; index++) {
        snapshot_source |= strcmp(argv[index], "mode=snapshot-source") == 0;
        snapshot_destination |= strcmp(argv[index], "mode=snapshot-destination") == 0;
        interrupt_mode |= strcmp(argv[index], "mode=interrupt") == 0;
    }
    if (snapshot_source) {
        logical_grant = 7;
        expected_target_tick = 57;
    } else if (snapshot_destination) {
        logical_grant = 57;
        expected_target_tick = 57;
    }
    if (snapshot_source &&
        (!qemu_plugin_request_time_control() ||
         qemu_plugin_register_time_advance_cb(advance_complete, NULL) != 0)) {
        return -1;
    }
    qemu_plugin_register_sim_shmem_dispatch_cb(publish, raw_ceiling,
                                                logical_ceiling, NULL);
    qemu_plugin_register_sim_shmem_settlement_cb(publish_settled,
                                                  exact_event, NULL);
    qemu_plugin_register_rr_handoff_cb(handoff, NULL);
    if (interrupt_mode) {
        qemu_plugin_register_control_boundary_cb(control_boundary, NULL);
    }
    return 0;
}
