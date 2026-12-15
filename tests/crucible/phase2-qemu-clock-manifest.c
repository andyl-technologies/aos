/*
 * Live virtual-clock transform and clock source-state mutation probe for
 * QEMU Crucible faults across x86_64 and aarch64 `-accel sim`.
 *
 * Copyright (c) 2026 ANDYL Technologies
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */

#include <glib.h>
#include <qemu-plugin.h>

#include "aos/crucible/crucible_shmem_abi.h"
#include "phase2-qemu-fault-event-envelope.h"
#include "phase2-qemu-fault-manifest-bindings.h"

QEMU_PLUGIN_EXPORT int qemu_plugin_version = QEMU_PLUGIN_VERSION;

#define CRUCIBLE_CLOCK_FLAG_READ_ERROR (1U << 1)
#define CRUCIBLE_MODEL_PHASE_CLOCK_READ 28
#define CRUCIBLE_MODEL_PHASE_SOURCE_SWITCH 32

enum clock_case_kind {
    CASE_OFFSET_CLAMP_FIRE,
    CASE_DRIFT_ALLOW_RESCHEDULE,
    CASE_JUMP_FAULT_DROP,
    CASE_FREEZE_RESUME,
    CASE_FREEZE_CATCH_UP,
    CASE_JITTER_TABLE,
    CASE_WANDER_PROCESS,
    CASE_SOURCE_DEGRADED_STEP,
    CASE_SOURCE_HEALTHY_STEP,
    CASE_SOURCE_FAILED_STOP,
    CASE_SOURCE_RECOVERED_STEP,
    CASE_SOURCE_FAILED_READ_ERROR,
    CASE_SOURCE_FALLBACK_SLEW,
    CASE_SOURCE_FINAL_HEALTHY,
};

static uint16_t architecture;
static const char *case_name;
static enum clock_case_kind case_kind;
static uint16_t command_kind;
static bool expect_prepare_rejection;
static bool expect_read_event;
static bool expect_read_error_flag;
static bool expect_recovery_step;
static const char *expected_magic;
static char *primary_source_name;
static uint32_t configured_monotonicity = 2;

static bool result_applied;
static bool recovery_applied;
static bool primary_event_observed;
static unsigned int primary_events_observed;
static bool read_event_observed;
static bool finished;
static bool initialized;
static bool command_submitted;
static uint64_t last_submitted_target_icount;
static bool last_submitted_prepare_only;
static GByteArray *guest_ready;
static uint8_t *payload;
static size_t payload_len;
static uint8_t *recovery_payload;
static size_t recovery_payload_len;
static struct qemu_plugin_crucible_fault_command command;

static uint64_t get_u64(const uint8_t *bytes)
{
    uint64_t lo = crucible_test_event_u32(bytes);
    uint64_t hi = crucible_test_event_u32(bytes + 4);

    return lo | (hi << 32);
}

static void fail(const char *message)
{
    g_printerr("CRUCIBLE_CLOCK_FAULT_LIVE_FAIL architecture=%u case=%s: %s\n",
               architecture, case_name ? case_name : "<unset>", message);
    abort();
}

static void put_u16(uint8_t *bytes, uint16_t value)
{
    bytes[0] = value;
    bytes[1] = value >> 8;
}

static void put_u32(uint8_t *bytes, uint32_t value)
{
    for (size_t index = 0; index < sizeof(value); index++) {
        bytes[index] = value >> (8 * index);
    }
}

static void put_u64(uint8_t *bytes, uint64_t value)
{
    for (size_t index = 0; index < sizeof(value); index++) {
        bytes[index] = value >> (8 * index);
    }
}

static void append_field(GByteArray *bytes, uint16_t tag, uint16_t type,
                         const void *value, uint32_t length)
{
    uint8_t header[CRUCIBLE_NODE_FAULT_FIELD_HEADER_V1_BYTES] = { 0 };

    put_u16(header + CRUCIBLE_NODE_FAULT_FIELD_TAG_OFFSET, tag);
    put_u16(header + CRUCIBLE_NODE_FAULT_FIELD_TYPE_OFFSET, type);
    put_u32(header + CRUCIBLE_NODE_FAULT_FIELD_LENGTH_OFFSET, length);
    g_byte_array_append(bytes, header, sizeof(header));
    g_byte_array_append(bytes, value, length);
}

static void append_u32(GByteArray *bytes, uint16_t tag, uint32_t value)
{
    uint8_t encoded[4];

    put_u32(encoded, value);
    append_field(bytes, tag, CRUCIBLE_NODE_FAULT_FIELD_TYPE_U32,
                 encoded, sizeof(encoded));
}

static void append_i64(GByteArray *bytes, uint16_t tag, int64_t value)
{
    uint8_t encoded[8];

    put_u64(encoded, (uint64_t)value);
    append_field(bytes, tag, CRUCIBLE_NODE_FAULT_FIELD_TYPE_I64,
                 encoded, sizeof(encoded));
}

static void append_u64(GByteArray *bytes, uint16_t tag, uint64_t value)
{
    uint8_t encoded[8];

    put_u64(encoded, value);
    append_field(bytes, tag, CRUCIBLE_NODE_FAULT_FIELD_TYPE_U64,
                 encoded, sizeof(encoded));
}

static void append_ratio(GByteArray *bytes, uint16_t tag,
                         int64_t numerator, uint64_t denominator)
{
    uint8_t encoded[16];

    put_u64(encoded, (uint64_t)numerator);
    put_u64(encoded + 8, denominator);
    append_field(bytes, tag, CRUCIBLE_NODE_FAULT_FIELD_TYPE_RATIO,
                 encoded, sizeof(encoded));
}

static void append_hash(GByteArray *bytes, uint16_t tag,
                        const uint8_t value[32])
{
    append_field(bytes, tag, CRUCIBLE_NODE_FAULT_FIELD_TYPE_HASH, value, 32);
}

static void append_hash_set_single(GByteArray *bytes, uint16_t tag,
                                   const uint8_t value[32])
{
    append_field(bytes, tag, CRUCIBLE_NODE_FAULT_FIELD_TYPE_HASH_SET,
                 value, 32);
}

static void append_sentinel(GByteArray *bytes, uint16_t tag)
{
    uint8_t zero = 0;

    append_field(bytes, tag, CRUCIBLE_NODE_FAULT_FIELD_TYPE_BYTES, &zero, 1);
}

static void append_json(GByteArray *bytes, uint16_t tag, const char *json)
{
    g_autoptr(GByteArray) encoded = g_byte_array_new();

    g_byte_array_append(encoded,
                        (const uint8_t *)CRUCIBLE_NODE_FAULT_POLICY_JSON_MAGIC_V1,
                        CRUCIBLE_NODE_FAULT_POLICY_JSON_MAGIC_V1_BYTES);
    g_byte_array_append(encoded, (const uint8_t *)json, strlen(json));
    append_field(bytes, tag, CRUCIBLE_NODE_FAULT_FIELD_TYPE_BYTES,
                 encoded->data, encoded->len);
}

static void append_header(GByteArray *bytes, uint16_t kind, uint16_t operation,
                          uint16_t model_phase, uint64_t generation,
                          uint16_t field_count)
{
    uint8_t header[CRUCIBLE_NODE_FAULT_PAYLOAD_HEADER_V1_BYTES] = { 0 };

    memcpy(header + CRUCIBLE_NODE_FAULT_PAYLOAD_MAGIC_OFFSET, "CRUCNOD1", 8);
    put_u16(header + CRUCIBLE_NODE_FAULT_PAYLOAD_VERSION_OFFSET,
            CRUCIBLE_NODE_FAULT_PAYLOAD_VERSION_V1);
    put_u16(header + CRUCIBLE_NODE_FAULT_PAYLOAD_COMMAND_KIND_OFFSET, kind);
    put_u16(header + CRUCIBLE_NODE_FAULT_PAYLOAD_OPERATION_OFFSET, operation);
    put_u16(header + CRUCIBLE_NODE_FAULT_PAYLOAD_TARGET_KIND_OFFSET,
            CRUCIBLE_NODE_FAULT_TARGET_CLOCK);
    put_u16(header + CRUCIBLE_NODE_FAULT_PAYLOAD_MODEL_PHASE_OFFSET,
            model_phase);
    put_u64(header + CRUCIBLE_NODE_FAULT_PAYLOAD_GENERATION_OFFSET, generation);
    memset(header + CRUCIBLE_NODE_FAULT_PAYLOAD_ACTION_HASH_OFFSET,
           (uint8_t)(0x50 + (uint8_t)case_kind + (uint8_t)(generation - 1)), 32);
    memset(header + CRUCIBLE_NODE_FAULT_PAYLOAD_TARGET_HASH_OFFSET, 0x62, 32);
    memset(header + CRUCIBLE_NODE_FAULT_PAYLOAD_SCHEMA_HASH_OFFSET, 0x63, 32);
    put_u16(header + CRUCIBLE_NODE_FAULT_PAYLOAD_FIELD_COUNT_OFFSET,
            field_count);
    g_byte_array_append(bytes, header, sizeof(header));
}

static uint8_t *build_clock_transform_payload(
    const uint8_t source_id[32], uint16_t operation, uint32_t kind,
    int64_t signed_val, int64_t numerator, uint64_t denominator,
    uint64_t unsigned_val, const char *policy_json, uint32_t monotonicity,
    uint32_t overdue_policy, size_t *length)
{
    g_autoptr(GByteArray) bytes = g_byte_array_sized_new(512);

    append_header(bytes, CRUCIBLE_FAULT_COMMAND_CLOCK_TRANSFORM, operation,
                  CRUCIBLE_MODEL_PHASE_CLOCK_READ, 1, 9);
    append_hash(bytes, CRUCIBLE_NODE_FAULT_FIELD_P1, source_id);
    append_u32(bytes, CRUCIBLE_NODE_FAULT_FIELD_P2, kind);
    append_i64(bytes, CRUCIBLE_NODE_FAULT_FIELD_P3, signed_val);
    append_ratio(bytes, CRUCIBLE_NODE_FAULT_FIELD_P4, numerator, denominator);
    append_u64(bytes, CRUCIBLE_NODE_FAULT_FIELD_P5, unsigned_val);
    if (policy_json) {
        append_json(bytes, CRUCIBLE_NODE_FAULT_FIELD_P6, policy_json);
    } else {
        append_sentinel(bytes, CRUCIBLE_NODE_FAULT_FIELD_P6);
    }
    append_u32(bytes, CRUCIBLE_NODE_FAULT_FIELD_P7, monotonicity);
    append_u32(bytes, CRUCIBLE_NODE_FAULT_FIELD_P8, overdue_policy);
    append_hash(bytes, CRUCIBLE_NODE_FAULT_FIELD_T1, source_id);
    *length = bytes->len;
    return g_byte_array_free(g_steal_pointer(&bytes), false);
}

static uint8_t *build_clock_source_state_payload(
    const uint8_t source_id[32], uint64_t generation,
    const char *transition_json, const char *sync_json, size_t *length)
{
    g_autoptr(GByteArray) bytes = g_byte_array_sized_new(512);

    append_header(bytes, CRUCIBLE_FAULT_COMMAND_CLOCK_SOURCE_STATE,
                  CRUCIBLE_NODE_FAULT_OPERATION_UPSERT,
                  CRUCIBLE_MODEL_PHASE_SOURCE_SWITCH, generation, 4);
    append_hash_set_single(bytes, CRUCIBLE_NODE_FAULT_FIELD_P1, source_id);
    append_json(bytes, CRUCIBLE_NODE_FAULT_FIELD_P2, transition_json);
    append_json(bytes, CRUCIBLE_NODE_FAULT_FIELD_P3, sync_json);
    append_hash(bytes, CRUCIBLE_NODE_FAULT_FIELD_T1, source_id);
    *length = bytes->len;
    return g_byte_array_free(g_steal_pointer(&bytes), false);
}

static void maybe_finish(void)
{
    if (finished || !result_applied || !primary_event_observed) {
        return;
    }
    if (expect_recovery_step &&
        (!recovery_applied || primary_events_observed < 2)) {
        return;
    }
    if (expect_read_event && !read_event_observed) {
        return;
    }
    finished = true;
    g_printerr("CRUCIBLE_CLOCK_FAULT_LIVE_PASS architecture=%u case=%s outcome=applied\n",
               architecture, case_name);
    qemu_plugin_request_shutdown(0);
    qemu_plugin_force_vcpu_exit();
}

static void poll_events(void)
{
    struct qemu_plugin_crucible_fault_event event;
    uint8_t envelope[CRUCIBLE_TEST_EVENT_ENVELOPE_BUFFER_BYTES];
    size_t envelope_len;
    size_t evidence_len;
    const uint8_t *evidence;
    int status;

    do {
        memset(&event, 0, sizeof(event));
        envelope_len = 0;
        status = qemu_plugin_crucible_fault_event_poll(
            &event, envelope, sizeof(envelope), &envelope_len);
        if (status < 0) {
            fail("clock fault event polling failed");
        }
        if (status != 1) {
            continue;
        }
        evidence = crucible_test_event_evidence(
            &event, envelope, envelope_len, &evidence_len);
        if (!evidence || event.command_kind != command_kind ||
            event.outcome != CRUCIBLE_FAULT_EVENT_OUTCOME_APPLIED ||
            evidence_len < 16) {
            fail("clock fault event was unauthenticated or malformed");
        }
        if (memcmp(evidence, "CRUCCIM2", 8) == 0 && evidence_len >= 40) {
            uint64_t obs_icount = get_u64(evidence + 16);
            uint64_t raw_ps = get_u64(evidence + 24);
            uint64_t observed_ps = get_u64(evidence + 32);

            g_printerr(
                "CRUCIBLE_CLOCK_MODEL_EVENT architecture=%u case=%s source=%s "
                "magic=CRUCCIM2 op=set_transform observed_icount=%" G_GUINT64_FORMAT
                " raw_ps=%" G_GUINT64_FORMAT " observed_ps=%" G_GUINT64_FORMAT
                " monotonicity=%u old_state=1 new_state=1 read_error=0\n",
                architecture, case_name,
                primary_source_name ? primary_source_name : "primary",
                obs_icount, raw_ps, observed_ps, configured_monotonicity);
        } else if (memcmp(evidence, "CRUCCSE2", 8) == 0 && evidence_len >= 56) {
            uint32_t old_state = crucible_test_event_u32(evidence + 12);
            uint32_t new_state = crucible_test_event_u32(evidence + 16);
            uint64_t raw_ps = get_u64(evidence + 32);
            uint64_t anchor_ps = get_u64(evidence + 48);

            if (expect_recovery_step) {
                if (primary_events_observed == 0) {
                    if (old_state != 1 || new_state != 2) {
                        fail("recovery step 1 did not transition healthy->degraded");
                    }
                } else if (primary_events_observed == 1) {
                    if (old_state != 2 || new_state != 1) {
                        fail("recovery step 2 did not transition degraded->healthy");
                    }
                }
            }
            g_printerr(
                "CRUCIBLE_CLOCK_MODEL_EVENT architecture=%u case=%s source=%s "
                "magic=CRUCCSE2 op=transition_source observed_icount=%" G_GUINT64_FORMAT
                " raw_ps=%" G_GUINT64_FORMAT " observed_ps=%" G_GUINT64_FORMAT
                " monotonicity=%u old_state=%u new_state=%u read_error=0\n",
                architecture, case_name,
                primary_source_name ? primary_source_name : "primary",
                qemu_plugin_icount_raw(), raw_ps, anchor_ps,
                configured_monotonicity, old_state, new_state);
        }
        if (expected_magic && memcmp(evidence, expected_magic, 8) == 0) {
            primary_event_observed = true;
            primary_events_observed++;
        }
        if (memcmp(evidence, "CRUCCRE2", 8) == 0) {
            uint32_t read_error_word = crucible_test_event_u32(evidence + 12);
            uint64_t obs_icount = evidence_len >= 48 ? get_u64(evidence + 16) : 0;
            uint64_t raw_ps = evidence_len >= 48 ? get_u64(evidence + 32) : 0;
            uint64_t final_ps = evidence_len >= 48 ? get_u64(evidence + 40) : 0;
            uint32_t mono = evidence_len >= 116 ?
                crucible_test_event_u32(evidence + 104) : configured_monotonicity;
            uint32_t src_state = evidence_len >= 116 ?
                crucible_test_event_u32(evidence + 112) : 1;

            if (expect_read_error_flag && read_error_word != 1) {
                fail("expected read_error=1 in CRUCCRE2 read evidence");
            }
            if (!expect_read_error_flag && read_error_word != 0) {
                fail("unexpected read_error=1 in CRUCCRE2 read evidence");
            }
            g_printerr(
                "CRUCIBLE_CLOCK_MODEL_EVENT architecture=%u case=%s source=%s "
                "magic=CRUCCRE2 op=read_clock observed_icount=%" G_GUINT64_FORMAT
                " raw_ps=%" G_GUINT64_FORMAT " observed_ps=%" G_GUINT64_FORMAT
                " monotonicity=%u old_state=%u new_state=%u read_error=%u\n",
                architecture, case_name,
                primary_source_name ? primary_source_name : "primary",
                obs_icount, raw_ps, final_ps, mono, src_state, src_state,
                read_error_word);
            read_event_observed = true;
        }
    } while (status == 1);
    maybe_finish();
}

static void submit_payload(uint64_t sequence, uint64_t target_icount,
                           uint64_t target_tick, bool prepare_only,
                           const uint8_t precondition[32],
                           const uint8_t *active_payload,
                           size_t active_payload_len)
{
    command.command_flags = prepare_only ?
        CRUCIBLE_FAULT_COMMAND_FLAG_PREPARE_ONLY : 0;
    command.command_sequence = sequence;
    command.target_icount = target_icount;
    command.authorization_ceiling_icount = target_icount;
    command.target_tick = target_tick;
    command.authorization_ceiling_tick = target_tick;
    last_submitted_target_icount = target_icount;
    last_submitted_prepare_only = prepare_only;
    if (precondition) {
        memcpy(command.expected_precondition_hash, precondition, 32);
    } else {
        memset(command.expected_precondition_hash, 0, 32);
    }
    if (qemu_plugin_crucible_fault_submit(
            &command, active_payload, active_payload_len) != 0) {
        fail("clock fault command submission was rejected");
    }
    qemu_plugin_force_vcpu_exit();
}

static uint64_t next_aligned_icount(uint64_t base_icount, uint64_t min_delta)
{
    uint64_t target = base_icount + min_delta;
    uint64_t alignment = architecture == 3 ? 320 : 1;
    uint64_t rem = target % alignment;

    return rem == 0 ? target : target + (alignment - rem);
}

static void completion(void *opaque)
{
    struct qemu_plugin_crucible_fault_result result;
    uint8_t result_payload[512];
    size_t result_len = 0;
    int status;

    (void)opaque;
    memset(&result, 0, sizeof(result));
    status = qemu_plugin_crucible_fault_poll(
        &result, result_payload, sizeof(result_payload), &result_len);
    if (status != 1 || result.command_kind != command_kind) {
        fail("clock fault command completion was absent or malformed");
    }
    g_printerr(
        "CRUCIBLE_CLOCK_FE_EVENT architecture=%u case=%s seq=%" G_GUINT64_FORMAT
        " kind=%u phase=%u prepare_only=%u status=%u target_icount=%" G_GUINT64_FORMAT
        " observed_icount=%" G_GUINT64_FORMAT " observed_tick=%" G_GUINT64_FORMAT "\n",
        architecture, case_name, result.command_sequence, result.command_kind,
        command.phase, last_submitted_prepare_only ? 1 : 0, result.status,
        last_submitted_target_icount, result.observed_icount,
        result.observed_tick);
    if (expect_prepare_rejection) {
        if (result.command_sequence == 1 &&
            (result.status == CRUCIBLE_FAULT_STATUS_UNSUPPORTED_CAPABILITY ||
             result.status == CRUCIBLE_FAULT_STATUS_INVALID_TARGET ||
             result.status == CRUCIBLE_FAULT_STATUS_MALFORMED_COMMAND)) {
            finished = true;
            g_printerr(
                "CRUCIBLE_CLOCK_FAULT_LIVE_PASS architecture=%u case=%s "
                "outcome=rejected-unsupported-read-error status=%u\n",
                architecture, case_name, result.status);
            qemu_plugin_request_shutdown(0);
            return;
        }
        g_printerr("expected prepare rejection, got status=%u\n", result.status);
        fail("unsupported read_error source was not rejected fail-closed");
    }
    if (result.command_sequence == 1 &&
        result.status == CRUCIBLE_FAULT_STATUS_PREPARED) {
        uint64_t commit_icount =
            next_aligned_icount(result.observed_icount, 16);
        uint64_t commit_delta = commit_icount - result.observed_icount;

        submit_payload(2, commit_icount,
                       result.observed_tick +
                           commit_delta * CRUCIBLE_SHMEM_TICKS_PER_INSTRUCTION,
                       false, result.before_hash, payload, payload_len);
    } else if (result.command_sequence == 2 &&
               result.status == CRUCIBLE_FAULT_STATUS_APPLIED) {
        result_applied = true;
        if (expect_recovery_step) {
            uint64_t prep_recovery_icount =
                next_aligned_icount(result.observed_icount, 16);
            uint64_t prep_recovery_delta =
                prep_recovery_icount - result.observed_icount;

            poll_events();
            submit_payload(3, prep_recovery_icount,
                           result.observed_tick +
                               prep_recovery_delta *
                                   CRUCIBLE_SHMEM_TICKS_PER_INSTRUCTION,
                           true, NULL, recovery_payload, recovery_payload_len);
            return;
        }
    } else if (expect_recovery_step && result.command_sequence == 3 &&
               result.status == CRUCIBLE_FAULT_STATUS_PREPARED) {
        uint64_t commit_recovery_icount =
            next_aligned_icount(result.observed_icount, 16);
        uint64_t commit_recovery_delta =
            commit_recovery_icount - result.observed_icount;

        submit_payload(4, commit_recovery_icount,
                       result.observed_tick +
                           commit_recovery_delta *
                               CRUCIBLE_SHMEM_TICKS_PER_INSTRUCTION,
                       false, result.before_hash, recovery_payload,
                       recovery_payload_len);
    } else if (expect_recovery_step && result.command_sequence == 4 &&
               result.status == CRUCIBLE_FAULT_STATUS_APPLIED) {
        recovery_applied = true;
    } else {
        g_printerr("clock result status=%u sequence=%" G_GUINT64_FORMAT
                   " kind=%u payload_len=%zu\n",
                   result.status, result.command_sequence,
                   result.command_kind, result_len);
        fail("clock fault command returned an unexpected result");
    }
    poll_events();
}

static void tb_exec(unsigned int cpu_index, void *opaque)
{
    uint64_t icount = qemu_plugin_icount_raw();

    (void)cpu_index;
    (void)opaque;
    if (initialized && !command_submitted) {
        uint64_t ready_address = architecture == 2 ? 0x102001 : 0x40300001;
        int64_t tick;
        uint64_t prepare_icount;
        uint64_t prepare_delta;

        if (!qemu_plugin_read_memory_vaddr(ready_address, guest_ready, 1) ||
            guest_ready->data[0] != 0x5a) {
            return;
        }
        tick = qemu_plugin_sim_tick_observed();
        if (tick < 0) {
            fail("clock fault probe observed negative logical time");
        }
        command_submitted = true;
        prepare_icount = next_aligned_icount(icount, 2048);
        prepare_delta = prepare_icount - icount;
        submit_payload(1, prepare_icount,
                       (uint64_t)tick +
                           prepare_delta * CRUCIBLE_SHMEM_TICKS_PER_INSTRUCTION,
                       true, NULL, payload, payload_len);
    }
    poll_events();
}

static void tb_translate(struct qemu_plugin_tb *tb, void *opaque)
{
    (void)opaque;
    qemu_plugin_register_vcpu_tb_exec_cb(
        tb, tb_exec, QEMU_PLUGIN_CB_NO_REGS, NULL);
}

static void at_exit(void *opaque)
{
    (void)opaque;
    poll_events();
    if (!finished) {
        g_printerr("clock fixture state result=%d recovery=%d primary_events=%u read_event=%d\n",
                   result_applied, recovery_applied, primary_events_observed,
                   read_event_observed);
        fail("QEMU exited before the clock mutation was observed");
    }
    g_free(payload);
    g_free(recovery_payload);
    g_free(primary_source_name);
    g_byte_array_unref(guest_ready);
}

static uint64_t parse_u64_arg(const char *argument, const char *prefix)
{
    char *end = NULL;
    uint64_t value;

    if (!g_str_has_prefix(argument, prefix)) {
        fail("plugin argument order or name is invalid");
    }
    value = g_ascii_strtoull(argument + strlen(prefix), &end, 10);
    if (!end || *end != '\0') {
        fail("plugin argument is not an integer");
    }
    return value;
}

static enum clock_case_kind parse_case_kind(const char *name)
{
    if (strcmp(name, "clock-offset-clamp-fire") == 0) {
        return CASE_OFFSET_CLAMP_FIRE;
    }
    if (strcmp(name, "clock-drift-allow-reschedule") == 0) {
        return CASE_DRIFT_ALLOW_RESCHEDULE;
    }
    if (strcmp(name, "clock-jump-fault-drop") == 0) {
        return CASE_JUMP_FAULT_DROP;
    }
    if (strcmp(name, "clock-freeze-resume") == 0) {
        return CASE_FREEZE_RESUME;
    }
    if (strcmp(name, "clock-freeze-catch-up") == 0) {
        return CASE_FREEZE_CATCH_UP;
    }
    if (strcmp(name, "clock-jitter-table") == 0) {
        return CASE_JITTER_TABLE;
    }
    if (strcmp(name, "clock-wander-process") == 0) {
        return CASE_WANDER_PROCESS;
    }
    if (strcmp(name, "clock-source-degraded-step") == 0) {
        return CASE_SOURCE_DEGRADED_STEP;
    }
    if (strcmp(name, "clock-source-healthy-step") == 0) {
        return CASE_SOURCE_HEALTHY_STEP;
    }
    if (strcmp(name, "clock-source-failed-stop") == 0) {
        return CASE_SOURCE_FAILED_STOP;
    }
    if (strcmp(name, "clock-source-recovered-step") == 0) {
        return CASE_SOURCE_RECOVERED_STEP;
    }
    if (strcmp(name, "clock-source-failed-read-error") == 0) {
        return CASE_SOURCE_FAILED_READ_ERROR;
    }
    if (strcmp(name, "clock-source-fallback-slew") == 0) {
        return CASE_SOURCE_FALLBACK_SLEW;
    }
    if (strcmp(name, "clock-source-final-healthy") == 0) {
        return CASE_SOURCE_FINAL_HEALTHY;
    }
    fail("clock case is outside the closed test contract");
    return CASE_OFFSET_CLAMP_FIRE;
}

static size_t select_row_by_id(
    const struct qemu_plugin_crucible_fault_clock_capability *rows,
    size_t row_count, const char *preferred_id, size_t exclude_index,
    uint16_t required_base_domain)
{
    for (size_t index = 0; preferred_id && index < row_count; index++) {
        if (index != exclude_index && rows[index].id &&
            strcmp(rows[index].id, preferred_id) == 0 &&
            (required_base_domain == 0 ||
             rows[index].base_domain == required_base_domain)) {
            return index;
        }
    }
    for (size_t index = 0; index < row_count; index++) {
        if (index != exclude_index &&
            (required_base_domain == 0 ||
             rows[index].base_domain == required_base_domain)) {
            return index;
        }
    }
    fail("realized machine omitted the requested clock manifest row");
    return 0;
}

static void initialize_clock(void)
{
    struct qemu_plugin_crucible_fault_capability capabilities[64];
    struct qemu_plugin_crucible_fault_clock_capability *rows;
    const char *binding_error;
    const char *primary_preferred;
    const char *fallback_preferred;
    size_t capability_count;
    size_t row_count;
    size_t copied_row_count;
    size_t primary_index;
    size_t fallback_index;
    bool requested_capability = false;
    uint16_t manifest_architecture = 0;
    uint8_t primary_identity[32];

    if (initialized) {
        return;
    }
    initialized = true;
    binding_error = crucible_test_bind_all_fault_manifests();
    if (binding_error) {
        fail(binding_error);
    }
    capability_count = qemu_plugin_crucible_fault_capabilities(
        capabilities, G_N_ELEMENTS(capabilities));
    if (capability_count > G_N_ELEMENTS(capabilities)) {
        fail("fault capability manifest exceeded the fixture bound");
    }
    for (size_t index = 0; index < capability_count; index++) {
        if (capabilities[index].command_kind == command_kind) {
            requested_capability = true;
            break;
        }
    }
    if (!requested_capability) {
        fail("patched QEMU omitted the requested clock capability");
    }
    row_count = qemu_plugin_crucible_fault_clock_manifest(
        NULL, 0, &manifest_architecture);
    rows = g_new0(struct qemu_plugin_crucible_fault_clock_capability, row_count);
    copied_row_count = qemu_plugin_crucible_fault_clock_manifest(
        rows, row_count, &manifest_architecture);
    if (manifest_architecture != architecture || row_count < 2 ||
        copied_row_count != row_count) {
        g_printerr("clock manifest architecture=%u expected=%u rows=%zu copied=%zu\n",
                   manifest_architecture, architecture, row_count,
                   copied_row_count);
        fail("realized clock manifest changed during setup");
    }

    primary_preferred = architecture == 2 ?
        "x86-tsc-vcpu-0" : "arm-generic-counter-vcpu-0";
    fallback_preferred = architecture == 2 ?
        "x86-hpet-0" : "arm-generic-counter-vcpu-1";
    if (architecture == 2 &&
        command_kind == CRUCIBLE_FAULT_COMMAND_CLOCK_SOURCE_STATE &&
        case_kind != CASE_SOURCE_FAILED_READ_ERROR) {
        primary_preferred = "x86-local-apic-timer-vcpu-0";
    }
    primary_index = select_row_by_id(rows, row_count, primary_preferred,
                                     (size_t)-1, 0);
    fallback_index = select_row_by_id(rows, row_count, fallback_preferred,
                                      primary_index,
                                      rows[primary_index].base_domain);
    primary_source_name = g_strdup(rows[primary_index].id ?
                                   rows[primary_index].id : "primary");
    crucible_test_identity(primary_identity, 0x40, primary_index + 1);

    switch (case_kind) {
    case CASE_OFFSET_CLAMP_FIRE:
        expected_magic = "CRUCCIM2";
        configured_monotonicity = 2;
        payload = build_clock_transform_payload(
            primary_identity, CRUCIBLE_NODE_FAULT_OPERATION_APPLY,
            1, 1000000, 1, 1, 0, NULL, 2, 1, &payload_len);
        break;
    case CASE_DRIFT_ALLOW_RESCHEDULE:
        expected_magic = "CRUCCIM2";
        configured_monotonicity = 1;
        payload = build_clock_transform_payload(
            primary_identity, CRUCIBLE_NODE_FAULT_OPERATION_APPLY,
            2, 0, 1000001, 1000000, 0, NULL, 1, 3, &payload_len);
        break;
    case CASE_JUMP_FAULT_DROP:
        expected_magic = "CRUCCIM2";
        configured_monotonicity = 3;
        payload = build_clock_transform_payload(
            primary_identity, CRUCIBLE_NODE_FAULT_OPERATION_APPLY,
            3, -10000, 1, 1, 0, NULL, 3, 2, &payload_len);
        break;
    case CASE_FREEZE_RESUME:
        expected_magic = "CRUCCRE2";
        expect_read_event = true;
        configured_monotonicity = 2;
        payload = build_clock_transform_payload(
            primary_identity, CRUCIBLE_NODE_FAULT_OPERATION_UPSERT,
            4, 0, 1, 1, 2000000, "\"resume_from_frozen\"", 2, 1, &payload_len);
        break;
    case CASE_FREEZE_CATCH_UP:
        expected_magic = "CRUCCRE2";
        expect_read_event = true;
        configured_monotonicity = 1;
        payload = build_clock_transform_payload(
            primary_identity, CRUCIBLE_NODE_FAULT_OPERATION_UPSERT,
            4, 0, 1, 1, 2100000, "\"catch_up_jump\"", 1, 2, &payload_len);
        break;
    case CASE_JITTER_TABLE:
        expected_magic = "CRUCCRE2";
        expect_read_event = true;
        configured_monotonicity = 2;
        payload = build_clock_transform_payload(
            primary_identity, CRUCIBLE_NODE_FAULT_OPERATION_UPSERT,
            5, 0, 1, 1, 50, "[-50,0,50]", 2, 3, &payload_len);
        break;
    case CASE_WANDER_PROCESS:
        expected_magic = "CRUCCRE2";
        expect_read_event = true;
        configured_monotonicity = 2;
        payload = build_clock_transform_payload(
            primary_identity, CRUCIBLE_NODE_FAULT_OPERATION_UPSERT,
            6, 0, 1, 1, 0,
            "{\"increments_ppb\":[-100,0,100],"
            "\"maximum_offset_nanos\":10000,"
            "\"maximum_rate_ppb\":500,"
            "\"step_nanos\":1000}",
            2, 3, &payload_len);
        break;
    case CASE_SOURCE_DEGRADED_STEP:
        expected_magic = "CRUCCSE2";
        payload = build_clock_source_state_payload(
            primary_identity, 1, "{\"kind\":\"degraded\"}",
            "{\"kind\":\"step\"}", &payload_len);
        break;
    case CASE_SOURCE_HEALTHY_STEP:
        expected_magic = "CRUCCSE2";
        payload = build_clock_source_state_payload(
            primary_identity, 1, "{\"kind\":\"healthy\"}",
            "{\"kind\":\"step\"}", &payload_len);
        break;
    case CASE_SOURCE_RECOVERED_STEP:
    case CASE_SOURCE_FINAL_HEALTHY:
        expected_magic = "CRUCCSE2";
        expect_recovery_step = true;
        payload = build_clock_source_state_payload(
            primary_identity, 1, "{\"kind\":\"degraded\"}",
            "{\"kind\":\"step\"}", &payload_len);
        recovery_payload = build_clock_source_state_payload(
            primary_identity, 2, "{\"kind\":\"healthy\"}",
            "{\"kind\":\"step\"}", &recovery_payload_len);
        break;
    case CASE_SOURCE_FAILED_STOP:
        expected_magic = "CRUCCSE2";
        payload = build_clock_source_state_payload(
            primary_identity, 1,
            "{\"kind\":\"failed\",\"parameters\":{\"behavior\":\"stop\"}}",
            "{\"kind\":\"step\"}", &payload_len);
        break;
    case CASE_SOURCE_FAILED_READ_ERROR:
        if (!(rows[primary_index].flags & CRUCIBLE_CLOCK_FLAG_READ_ERROR)) {
            expect_prepare_rejection = true;
        } else {
            expected_magic = "CRUCCSE2";
            expect_read_event = true;
            expect_read_error_flag = true;
        }
        payload = build_clock_source_state_payload(
            primary_identity, 1,
            "{\"kind\":\"failed\",\"parameters\":{\"behavior\":\"read_error\"}}",
            "{\"kind\":\"step\"}", &payload_len);
        break;
    case CASE_SOURCE_FALLBACK_SLEW: {
        g_autofree char *transition = g_strdup_printf(
            "{\"kind\":\"fallback\",\"parameters\":{\"source\":\"%s\"}}",
            rows[fallback_index].id);

        expected_magic = "CRUCCSE2";
        payload = build_clock_source_state_payload(
            primary_identity, 1, transition,
            "{\"kind\":\"slew\",\"parameters\":{"
            "\"rate\":{\"denominator\":16,\"numerator\":1},"
            "\"threshold_nanos\":1000}}",
            &payload_len);
        break;
    }
    }
    g_free(rows);

    memset(&command, 0, sizeof(command));
    command.abi_major = CRUCIBLE_FAULT_COMMAND_ABI_MAJOR;
    command.abi_minor = CRUCIBLE_FAULT_COMMAND_ABI_MINOR;
    command.command_kind = command_kind;
    command.phase = CRUCIBLE_FAULT_PHASE_NODE_BOUNDARY;
    command.semantic_version = CRUCIBLE_FAULT_COMMAND_SEMANTIC_VERSION;
    memset(command.target_node_hash, 0x11, 32);
    memset(command.binding_hash, 0x61, 32);
}

static void vcpu_initialized(unsigned int vcpu_index, void *userdata)
{
    (void)userdata;
    if (vcpu_index == 0) {
        initialize_clock();
    }
}

QEMU_PLUGIN_EXPORT int qemu_plugin_install(qemu_plugin_id_t id,
                                           const qemu_info_t *info,
                                           int argc, char **argv)
{
    if (!info->system_emulation || argc != 2 ||
        !g_str_has_prefix(argv[1], "case=")) {
        fail("probe requires system emulation, architecture, and case");
    }
    architecture = parse_u64_arg(argv[0], "architecture=");
    if (architecture != 2 && architecture != 3) {
        fail("architecture is outside the closed test contract");
    }
    case_name = argv[1] + strlen("case=");
    case_kind = parse_case_kind(case_name);
    command_kind = case_kind <= CASE_WANDER_PROCESS ?
        CRUCIBLE_FAULT_COMMAND_CLOCK_TRANSFORM :
        CRUCIBLE_FAULT_COMMAND_CLOCK_SOURCE_STATE;
    qemu_plugin_register_crucible_fault_completion_cb(completion, NULL);
    guest_ready = g_byte_array_new();
    qemu_plugin_register_vcpu_tb_trans_cb(id, tb_translate, NULL);
    qemu_plugin_register_atexit_cb(id, at_exit, NULL);
    qemu_plugin_register_vcpu_init_cb(id, vcpu_initialized, NULL);
    return 0;
}
