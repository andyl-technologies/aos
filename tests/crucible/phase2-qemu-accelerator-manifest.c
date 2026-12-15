/*
 * Live co-simulated accelerator lifecycle, device-memory, and service-rate
 * fault probe for QEMU Crucible faults across x86_64 and aarch64 `-accel sim`.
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

#define CRUCIBLE_ACCELERATOR_EVIDENCE_BYTES 256
#define CRUCIBLE_ACCELERATOR_MODEL_PHASE_BOUNDARY 1

enum accelerator_case_kind {
    CASE_DISAPPEAR_PRESERVE,
    CASE_RECONNECT_PRESERVE,
    CASE_RESET_CLEAR,
    CASE_MEMORY_CORRECTED,
    CASE_MEMORY_UNCORRECTABLE,
    CASE_MEMORY_TRANSFORM,
    CASE_SERVICE_CAPACITY,
    CASE_SERVICE_MEMORY_RATE,
    CASE_SERVICE_JOB_RATE,
};

static uint16_t architecture;
static const char *case_name;
static enum accelerator_case_kind case_kind;
static uint16_t command_kind;
static bool expect_event;
static bool expect_update_roundtrip;
static const char *expected_magic;

static bool result_applied;
static bool update_applied;
static bool event_observed;
static bool finished;
static bool initialized;
static bool command_submitted;
static uint64_t last_submitted_target_icount;
static bool last_submitted_prepare_only;
static GByteArray *guest_ready;
static uint8_t device_id[32];
static char device_id_hex[65];
static uint8_t first_after_hash[32];
static uint8_t *payload;
static size_t payload_len;
static uint8_t *update_payload;
static size_t update_payload_len;
static struct qemu_plugin_crucible_fault_command command;

static void fail(const char *message)
{
    g_printerr("CRUCIBLE_ACCELERATOR_FAULT_LIVE_FAIL architecture=%u case=%s: %s\n",
               architecture, case_name ? case_name : "<unset>", message);
    abort();
}

static uint32_t get_u32(const uint8_t *bytes)
{
    return (uint32_t)bytes[0] | ((uint32_t)bytes[1] << 8) |
           ((uint32_t)bytes[2] << 16) | ((uint32_t)bytes[3] << 24);
}

static uint64_t get_u64(const uint8_t *bytes)
{
    return (uint64_t)get_u32(bytes) | ((uint64_t)get_u32(bytes + 4) << 32);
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

static uint64_t rol64_u64(uint64_t value, uint32_t shift)
{
    return (value << shift) | (value >> (64 - shift));
}

/* Matches `fault_object_id_hash_v1` / `qemu_crucible_fault_accelerator_device_id`. */
static void compute_fault_object_id(const char *object_id, uint8_t output[32])
{
    static const uint64_t initial[4] = {
        UINT64_C(0x243f6a8885a308d3), UINT64_C(0x13198a2e03707344),
        UINT64_C(0xa4093822299f31d0), UINT64_C(0x082efa98ec4e6c89),
    };
    const char *parts[3] = {
        "crucible.content-hash.v1",
        "crucible.fault-object.v1",
        object_id,
    };
    uint64_t lanes[4];
    uint64_t written = 0;

    memcpy(lanes, initial, sizeof(lanes));
    for (size_t part = 0; part < G_N_ELEMENTS(parts); part++) {
        size_t length = strlen(parts[part]);
        uint64_t words = length;

#define MIX_WORD(value) do { \
        uint64_t mix_value = (value); \
        for (size_t lane = 0; lane < 4; lane++) { \
            uint32_t rotation = 13 + lane * 7; \
            uint64_t salt = lane * UINT64_C(0xd6e8feb86659fd93); \
            lanes[lane] ^= mix_value + salt; \
            lanes[lane] = rol64_u64(lanes[lane], rotation) * \
                          UINT64_C(0x9e3779b185ebca87); \
            lanes[lane] ^= lanes[lane] >> 33; \
        } \
    } while (0)
        MIX_WORD(words);
        written += 8;
        for (size_t offset = 0; offset < length; offset += 8) {
            uint8_t word[8] = { 0 };
            size_t take = MIN((size_t)8, length - offset);

            memcpy(word, parts[part] + offset, take);
            MIX_WORD(get_u64(word));
        }
        written += length;
    }
#undef MIX_WORD
    for (size_t lane = 0; lane < 4; lane++) {
        uint64_t word = lanes[lane] + written +
            lane * UINT64_C(0x9e3779b97f4a7c15);

        word ^= word >> 30;
        word *= UINT64_C(0xbf58476d1ce4e5b9);
        word ^= word >> 27;
        word *= UINT64_C(0x94d049bb133111eb);
        word ^= word >> 31;
        put_u64(output + lane * 8, word);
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

static void append_bool(GByteArray *bytes, uint16_t tag, bool value)
{
    uint8_t encoded = value ? 1 : 0;

    append_field(bytes, tag, CRUCIBLE_NODE_FAULT_FIELD_TYPE_BOOL,
                 &encoded, sizeof(encoded));
}

static void append_u32(GByteArray *bytes, uint16_t tag, uint32_t value)
{
    uint8_t encoded[4];

    put_u32(encoded, value);
    append_field(bytes, tag, CRUCIBLE_NODE_FAULT_FIELD_TYPE_U32,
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
                         uint64_t numerator, uint64_t denominator)
{
    uint8_t encoded[16];

    put_u64(encoded, numerator);
    put_u64(encoded + 8, denominator);
    append_field(bytes, tag, CRUCIBLE_NODE_FAULT_FIELD_TYPE_RATIO,
                 encoded, sizeof(encoded));
}

static void append_hash(GByteArray *bytes, uint16_t tag,
                        const uint8_t value[32])
{
    append_field(bytes, tag, CRUCIBLE_NODE_FAULT_FIELD_TYPE_HASH, value, 32);
}

static void append_bytes(GByteArray *bytes, uint16_t tag,
                         const uint8_t *value, uint32_t length)
{
    append_field(bytes, tag, CRUCIBLE_NODE_FAULT_FIELD_TYPE_BYTES,
                 value, length);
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
                          uint64_t generation, uint16_t field_count)
{
    uint8_t header[CRUCIBLE_NODE_FAULT_PAYLOAD_HEADER_V1_BYTES] = { 0 };

    memcpy(header + CRUCIBLE_NODE_FAULT_PAYLOAD_MAGIC_OFFSET, "CRUCNOD1", 8);
    put_u16(header + CRUCIBLE_NODE_FAULT_PAYLOAD_VERSION_OFFSET,
            CRUCIBLE_NODE_FAULT_PAYLOAD_VERSION_V1);
    put_u16(header + CRUCIBLE_NODE_FAULT_PAYLOAD_COMMAND_KIND_OFFSET, kind);
    put_u16(header + CRUCIBLE_NODE_FAULT_PAYLOAD_OPERATION_OFFSET, operation);
    put_u16(header + CRUCIBLE_NODE_FAULT_PAYLOAD_TARGET_KIND_OFFSET,
            CRUCIBLE_NODE_FAULT_TARGET_ACCELERATOR);
    put_u16(header + CRUCIBLE_NODE_FAULT_PAYLOAD_MODEL_PHASE_OFFSET,
            CRUCIBLE_ACCELERATOR_MODEL_PHASE_BOUNDARY);
    put_u64(header + CRUCIBLE_NODE_FAULT_PAYLOAD_GENERATION_OFFSET, generation);
    memset(header + CRUCIBLE_NODE_FAULT_PAYLOAD_ACTION_HASH_OFFSET,
           (uint8_t)(0x70 + (uint8_t)case_kind + (uint8_t)(generation - 1)), 32);
    memcpy(header + CRUCIBLE_NODE_FAULT_PAYLOAD_TARGET_HASH_OFFSET,
           device_id, 32);
    memset(header + CRUCIBLE_NODE_FAULT_PAYLOAD_SCHEMA_HASH_OFFSET, 0x73, 32);
    put_u16(header + CRUCIBLE_NODE_FAULT_PAYLOAD_FIELD_COUNT_OFFSET,
            field_count);
    g_byte_array_append(bytes, header, sizeof(header));
}

static uint8_t *build_lifecycle_payload(uint32_t transition,
                                        uint32_t queue_policy,
                                        uint32_t memory_policy,
                                        size_t *length)
{
    g_autoptr(GByteArray) bytes = g_byte_array_sized_new(256);

    append_header(bytes, CRUCIBLE_FAULT_COMMAND_ACCELERATOR_LIFECYCLE,
                  CRUCIBLE_NODE_FAULT_OPERATION_UPSERT, 1, 5);
    append_hash(bytes, CRUCIBLE_NODE_FAULT_FIELD_P1, device_id);
    append_u32(bytes, CRUCIBLE_NODE_FAULT_FIELD_P2, transition);
    append_u32(bytes, CRUCIBLE_NODE_FAULT_FIELD_P3, queue_policy);
    append_u32(bytes, CRUCIBLE_NODE_FAULT_FIELD_P4, memory_policy);
    append_hash(bytes, CRUCIBLE_NODE_FAULT_FIELD_T1, device_id);
    *length = bytes->len;
    return g_byte_array_free(g_steal_pointer(&bytes), false);
}

static uint8_t *build_memory_event_payload(
    uint64_t start, uint64_t mem_length, bool has_ecc, uint32_t ecc,
    bool has_syndrome, uint64_t syndrome, bool has_transform,
    const uint8_t *transform, uint32_t transform_len, size_t *length)
{
    g_autoptr(GByteArray) bytes = g_byte_array_sized_new(320);

    append_header(bytes, CRUCIBLE_FAULT_COMMAND_ACCELERATOR_MEMORY_EVENT,
                  CRUCIBLE_NODE_FAULT_OPERATION_APPLY, 1, 9);
    append_u64(bytes, CRUCIBLE_NODE_FAULT_FIELD_P1, start);
    append_u64(bytes, CRUCIBLE_NODE_FAULT_FIELD_P2, mem_length);
    append_bool(bytes, CRUCIBLE_NODE_FAULT_FIELD_P3, has_ecc);
    append_u32(bytes, CRUCIBLE_NODE_FAULT_FIELD_P4, ecc);
    append_bool(bytes, CRUCIBLE_NODE_FAULT_FIELD_P5, has_syndrome);
    append_u64(bytes, CRUCIBLE_NODE_FAULT_FIELD_P6, syndrome);
    append_bool(bytes, CRUCIBLE_NODE_FAULT_FIELD_P7, has_transform);
    append_bytes(bytes, CRUCIBLE_NODE_FAULT_FIELD_P8, transform, transform_len);
    append_hash(bytes, CRUCIBLE_NODE_FAULT_FIELD_T1, device_id);
    *length = bytes->len;
    return g_byte_array_free(g_steal_pointer(&bytes), false);
}

static uint8_t *build_service_payload(uint64_t generation,
                                      uint64_t numerator, uint64_t denominator,
                                      bool has_memory_rate,
                                      uint64_t memory_rate,
                                      bool has_job_rate, uint64_t job_rate,
                                      const char *thermal_json,
                                      size_t *length)
{
    g_autoptr(GByteArray) bytes = g_byte_array_sized_new(320);

    append_header(bytes, CRUCIBLE_FAULT_COMMAND_ACCELERATOR_SERVICE,
                  CRUCIBLE_NODE_FAULT_OPERATION_UPSERT, generation, 7);
    append_ratio(bytes, CRUCIBLE_NODE_FAULT_FIELD_P1, numerator, denominator);
    append_bool(bytes, CRUCIBLE_NODE_FAULT_FIELD_P2, has_memory_rate);
    append_u64(bytes, CRUCIBLE_NODE_FAULT_FIELD_P3, memory_rate);
    append_bool(bytes, CRUCIBLE_NODE_FAULT_FIELD_P4, has_job_rate);
    append_u64(bytes, CRUCIBLE_NODE_FAULT_FIELD_P5, job_rate);
    append_json(bytes, CRUCIBLE_NODE_FAULT_FIELD_P6, thermal_json);
    append_hash(bytes, CRUCIBLE_NODE_FAULT_FIELD_T1, device_id);
    *length = bytes->len;
    return g_byte_array_free(g_steal_pointer(&bytes), false);
}

static void maybe_finish(void)
{
    if (finished || !result_applied) {
        return;
    }
    if (expect_event && !event_observed) {
        return;
    }
    if (expect_update_roundtrip && !update_applied) {
        return;
    }
    finished = true;
    g_printerr("CRUCIBLE_ACCELERATOR_FAULT_LIVE_PASS architecture=%u case=%s outcome=applied\n",
               architecture, case_name);
    qemu_plugin_request_shutdown(0);
    qemu_plugin_force_vcpu_exit();
}

static void validate_lifecycle_evidence(const uint8_t *evidence)
{
    uint32_t old_lifecycle = get_u32(evidence + 8);
    uint32_t new_lifecycle = get_u32(evidence + 12);
    uint32_t transition = get_u32(evidence + 16);
    uint32_t queue_policy = get_u32(evidence + 20);
    uint32_t memory_policy = get_u32(evidence + 24);
    uint64_t new_reset_gen = get_u64(evidence + 40);
    uint64_t new_memory_gen = get_u64(evidence + 56);

    if (old_lifecycle != 1 || memcmp(evidence + 64, device_id, 32) != 0) {
        fail("CRUCALE1 lifecycle evidence device identity or initial state mismatch");
    }
    switch (case_kind) {
    case CASE_DISAPPEAR_PRESERVE:
        if (new_lifecycle != 2 || transition != 1 || queue_policy != 1 ||
            memory_policy != 1 || new_reset_gen != 0 || new_memory_gen != 0) {
            fail("CRUCALE1 disappear-preserve fields mismatch");
        }
        break;
    case CASE_RECONNECT_PRESERVE:
        if (new_lifecycle != 1 || transition != 3 || queue_policy != 1 ||
            memory_policy != 1 || new_reset_gen != 1 || new_memory_gen != 0) {
            fail("CRUCALE1 reconnect-preserve fields mismatch");
        }
        break;
    case CASE_RESET_CLEAR:
        if (new_lifecycle != 1 || transition != 2 || queue_policy != 3 ||
            memory_policy != 2 || new_reset_gen != 1 || new_memory_gen != 1) {
            fail("CRUCALE1 reset-clear fields mismatch");
        }
        break;
    default:
        fail("unexpected CRUCALE1 evidence for non-lifecycle case");
    }
    g_printerr(
        "CRUCIBLE_ACCEL_MODEL_EVENT architecture=%u case=%s op=apply_lifecycle "
        "device_id_hex=%s transition=%u queue_policy=%u memory_policy=%u "
        "old_lifecycle=%u new_lifecycle=%u reset_gen=%" G_GUINT64_FORMAT
        " memory_gen=%" G_GUINT64_FORMAT "\n",
        architecture, case_name, device_id_hex, transition, queue_policy,
        memory_policy, old_lifecycle, new_lifecycle, new_reset_gen,
        new_memory_gen);
}

static void validate_memory_evidence(const uint8_t *evidence)
{
    uint64_t start = get_u64(evidence + 16);
    uint64_t length = get_u64(evidence + 24);
    uint32_t ecc = get_u32(evidence + 32);
    uint32_t has_syndrome = get_u32(evidence + 36);
    uint64_t syndrome = get_u64(evidence + 40);
    uint64_t memory_gen = get_u64(evidence + 48);
    uint64_t corrected = get_u64(evidence + 56);
    uint64_t uncorrectable = get_u64(evidence + 64);

    switch (case_kind) {
    case CASE_MEMORY_CORRECTED:
        if (start != 0 || length != 64 || ecc != 1 || has_syndrome != 1 ||
            syndrome != 0x1234 || memory_gen != 0 || corrected != 1 ||
            uncorrectable != 0) {
            fail("CRUCAMI1 corrected-ECC evidence mismatch");
        }
        break;
    case CASE_MEMORY_UNCORRECTABLE:
        if (start != 64 || length != 64 || ecc != 2 || has_syndrome != 1 ||
            syndrome != 0x5678 || memory_gen != 0 || corrected != 0 ||
            uncorrectable != 1) {
            fail("CRUCAMI1 uncorrectable-ECC evidence mismatch");
        }
        break;
    case CASE_MEMORY_TRANSFORM:
        if (start != 128 || length != 4 || ecc != 0 || has_syndrome != 0 ||
            syndrome != 0 || memory_gen != 1 || corrected != 0 ||
            uncorrectable != 0 ||
            memcmp(evidence + 72, evidence + 104, 32) == 0) {
            fail("CRUCAMI1 transform evidence mismatch");
        }
        break;
    default:
        fail("unexpected CRUCAMI1 evidence for non-memory case");
    }
    g_printerr(
        "CRUCIBLE_ACCEL_MODEL_EVENT architecture=%u case=%s op=apply_memory_event "
        "offset=%" G_GUINT64_FORMAT " length=%" G_GUINT64_FORMAT
        " ecc=%u has_syndrome=%u syndrome=%" G_GUINT64_FORMAT
        " memory_gen=%" G_GUINT64_FORMAT "\n",
        architecture, case_name, start, length, ecc, has_syndrome, syndrome,
        memory_gen);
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
            fail("accelerator fault event polling failed");
        }
        if (status != 1) {
            continue;
        }
        evidence = crucible_test_event_evidence(
            &event, envelope, envelope_len, &evidence_len);
        if (!evidence || event.command_kind != command_kind ||
            event.outcome != CRUCIBLE_FAULT_EVENT_OUTCOME_APPLIED ||
            evidence_len != CRUCIBLE_ACCELERATOR_EVIDENCE_BYTES) {
            fail("accelerator fault event was unauthenticated or malformed");
        }
        if (!expected_magic || memcmp(evidence, expected_magic, 8) != 0) {
            fail("accelerator fault event magic did not match case expectation");
        }
        if (memcmp(evidence, "CRUCALE1", 8) == 0) {
            validate_lifecycle_evidence(evidence);
        } else if (memcmp(evidence, "CRUCAMI1", 8) == 0) {
            validate_memory_evidence(evidence);
        } else {
            fail("unexpected accelerator evidence magic");
        }
        event_observed = true;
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
        fail("accelerator fault command submission was rejected");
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
        fail("accelerator fault command completion was absent or malformed");
    }
    g_printerr(
        "CRUCIBLE_ACCEL_FE_EVENT architecture=%u case=%s seq=%" G_GUINT64_FORMAT
        " kind=%u phase=%u prepare_only=%u status=%u target_icount=%" G_GUINT64_FORMAT
        " observed_icount=%" G_GUINT64_FORMAT " observed_tick=%" G_GUINT64_FORMAT "\n",
        architecture, case_name, result.command_sequence, result.command_kind,
        command.phase, last_submitted_prepare_only ? 1 : 0, result.status,
        last_submitted_target_icount, result.observed_icount,
        result.observed_tick);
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
        if (expect_update_roundtrip) {
            uint64_t prep_update_icount =
                next_aligned_icount(result.observed_icount, 16);
            uint64_t prep_update_delta =
                prep_update_icount - result.observed_icount;

            if (memcmp(result.before_hash, result.after_hash, 32) == 0) {
                fail("service rule UPSERT gen=1 did not update canonical rule-table digest");
            }
            g_printerr(
                "CRUCIBLE_ACCEL_MODEL_EVENT architecture=%u case=%s "
                "op=configure_service generation=1 seq=%" G_GUINT64_FORMAT "\n",
                architecture, case_name, result.command_sequence);
            memcpy(first_after_hash, result.after_hash, 32);
            submit_payload(3, prep_update_icount,
                           result.observed_tick +
                               prep_update_delta *
                                   CRUCIBLE_SHMEM_TICKS_PER_INSTRUCTION,
                           true, NULL, update_payload, update_payload_len);
        }
    } else if (expect_update_roundtrip && result.command_sequence == 3 &&
               result.status == CRUCIBLE_FAULT_STATUS_PREPARED) {
        uint64_t commit_update_icount =
            next_aligned_icount(result.observed_icount, 16);
        uint64_t commit_update_delta =
            commit_update_icount - result.observed_icount;

        if (memcmp(result.before_hash, first_after_hash, 32) != 0) {
            fail("service rule UPSERT gen=2 prepare did not observe gen=1 rule-table digest");
        }
        submit_payload(4, commit_update_icount,
                       result.observed_tick +
                           commit_update_delta *
                               CRUCIBLE_SHMEM_TICKS_PER_INSTRUCTION,
                       false, result.before_hash, update_payload,
                       update_payload_len);
    } else if (expect_update_roundtrip && result.command_sequence == 4 &&
               result.status == CRUCIBLE_FAULT_STATUS_APPLIED) {
        if (memcmp(result.after_hash, first_after_hash, 32) == 0) {
            fail("service rule UPSERT gen=2 did not advance canonical rule-table digest");
        }
        g_printerr(
            "CRUCIBLE_ACCEL_MODEL_EVENT architecture=%u case=%s "
            "op=configure_service generation=2 seq=%" G_GUINT64_FORMAT "\n",
            architecture, case_name, result.command_sequence);
        update_applied = true;
    } else {
        g_printerr("accelerator result status=%u sequence=%" G_GUINT64_FORMAT
                   " kind=%u payload_len=%zu\n",
                   result.status, result.command_sequence,
                   result.command_kind, result_len);
        fail("accelerator fault command returned an unexpected result");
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
            fail("accelerator fault probe observed negative logical time");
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
        g_printerr("accelerator fixture state result=%d update=%d event=%d\n",
                   result_applied, update_applied, event_observed);
        fail("QEMU exited before the accelerator fault was observed");
    }
    g_free(payload);
    g_free(update_payload);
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

static enum accelerator_case_kind parse_case_kind(const char *name)
{
    if (strcmp(name, "accelerator-disappear-preserve") == 0) {
        return CASE_DISAPPEAR_PRESERVE;
    }
    if (strcmp(name, "accelerator-reconnect-preserve") == 0) {
        return CASE_RECONNECT_PRESERVE;
    }
    if (strcmp(name, "accelerator-reset-clear") == 0) {
        return CASE_RESET_CLEAR;
    }
    if (strcmp(name, "accelerator-memory-corrected") == 0) {
        return CASE_MEMORY_CORRECTED;
    }
    if (strcmp(name, "accelerator-memory-uncorrectable") == 0) {
        return CASE_MEMORY_UNCORRECTABLE;
    }
    if (strcmp(name, "accelerator-memory-transform") == 0) {
        return CASE_MEMORY_TRANSFORM;
    }
    if (strcmp(name, "accelerator-service-capacity") == 0) {
        return CASE_SERVICE_CAPACITY;
    }
    if (strcmp(name, "accelerator-service-memory-rate") == 0) {
        return CASE_SERVICE_MEMORY_RATE;
    }
    if (strcmp(name, "accelerator-service-job-rate") == 0) {
        return CASE_SERVICE_JOB_RATE;
    }
    fail("accelerator case is outside the closed test contract");
    return CASE_DISAPPEAR_PRESERVE;
}

static void initialize_accelerator(void)
{
    static const uint8_t zero_byte[1] = { 0 };
    static const uint8_t transform_bytes[4] = { 0xde, 0xad, 0xbe, 0xef };
    struct qemu_plugin_crucible_fault_capability capabilities[64];
    struct qemu_plugin_crucible_fault_accelerator_capability row;
    const char *binding_error;
    size_t capability_count;
    size_t row_count;
    size_t copied_row_count;
    bool requested_capability = false;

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
        fail("patched QEMU omitted the requested accelerator capability");
    }

    row_count = qemu_plugin_crucible_fault_accelerator_manifest(NULL, 0);
    memset(&row, 0, sizeof(row));
    copied_row_count =
        qemu_plugin_crucible_fault_accelerator_manifest(&row, 1);
    if (row_count != 1 || copied_row_count != 1 || !row.id ||
        strcmp(row.id, "accelerator-0") != 0 || !row.implementation ||
        strcmp(row.implementation, "virtio-crucible-accelerator-v1") != 0 ||
        row.class_mask != 0x7 || row.fault_family_mask != 0xf ||
        row.queue_start != 0 || row.queue_end != 0 || row.queue_depth != 64 ||
        row.maximum_input_bytes != 4608 || row.maximum_output_bytes != 4608 ||
        row.device_memory_bytes != 65536 || row.ecc_mode_mask != 0x3 ||
        row.job_kind_count != 3 || row.vmstate != 1) {
        fail("realized accelerator manifest did not match virtio-crucible-accelerator-v1 contract");
    }
    compute_fault_object_id(row.id, device_id);
    for (size_t index = 0; index < sizeof(device_id); index++) {
        g_snprintf(device_id_hex + index * 2, 3, "%02x", device_id[index]);
    }

    switch (case_kind) {
    case CASE_DISAPPEAR_PRESERVE:
        expect_event = true;
        expected_magic = "CRUCALE1";
        payload = build_lifecycle_payload(1, 1, 1, &payload_len);
        break;
    case CASE_RECONNECT_PRESERVE:
        expect_event = true;
        expected_magic = "CRUCALE1";
        payload = build_lifecycle_payload(3, 1, 1, &payload_len);
        break;
    case CASE_RESET_CLEAR:
        expect_event = true;
        expected_magic = "CRUCALE1";
        payload = build_lifecycle_payload(2, 3, 2, &payload_len);
        break;
    case CASE_MEMORY_CORRECTED:
        expect_event = true;
        expected_magic = "CRUCAMI1";
        payload = build_memory_event_payload(
            0, 64, true, 1, true, 0x1234, false, zero_byte, 1, &payload_len);
        break;
    case CASE_MEMORY_UNCORRECTABLE:
        expect_event = true;
        expected_magic = "CRUCAMI1";
        payload = build_memory_event_payload(
            64, 64, true, 2, true, 0x5678, false, zero_byte, 1, &payload_len);
        break;
    case CASE_MEMORY_TRANSFORM:
        expect_event = true;
        expected_magic = "CRUCAMI1";
        payload = build_memory_event_payload(
            128, 4, false, 0, false, 0, true, transform_bytes,
            sizeof(transform_bytes), &payload_len);
        break;
    case CASE_SERVICE_CAPACITY: {
        const char *thermal =
            "{\"power_milliwatts\":150000,\"temperature_millikelvin\":320000}";

        expect_update_roundtrip = true;
        payload = build_service_payload(
            1, 1, 2, false, 0, false, 0, thermal, &payload_len);
        update_payload = build_service_payload(
            2, 1, 4, false, 0, false, 0, thermal, &update_payload_len);
        break;
    }
    case CASE_SERVICE_MEMORY_RATE: {
        const char *thermal =
            "{\"power_milliwatts\":175000,\"temperature_millikelvin\":330000}";

        expect_update_roundtrip = true;
        payload = build_service_payload(
            1, 1, 1, true, 1048576, false, 0, thermal, &payload_len);
        update_payload = build_service_payload(
            2, 1, 1, true, 524288, false, 0, thermal, &update_payload_len);
        break;
    }
    case CASE_SERVICE_JOB_RATE: {
        const char *thermal =
            "{\"power_milliwatts\":200000,\"temperature_millikelvin\":340000}";

        expect_update_roundtrip = true;
        payload = build_service_payload(
            1, 1, 1, false, 0, true, 1000, thermal, &payload_len);
        update_payload = build_service_payload(
            2, 1, 1, false, 0, true, 500, thermal, &update_payload_len);
        break;
    }
    }

    memset(&command, 0, sizeof(command));
    command.abi_major = CRUCIBLE_FAULT_COMMAND_ABI_MAJOR;
    command.abi_minor = CRUCIBLE_FAULT_COMMAND_ABI_MINOR;
    command.command_kind = command_kind;
    command.phase = CRUCIBLE_FAULT_PHASE_NODE_BOUNDARY;
    command.semantic_version = CRUCIBLE_FAULT_COMMAND_SEMANTIC_VERSION;
    memset(command.target_node_hash, 0x11, 32);
    memset(command.binding_hash, 0x71, 32);
}

static void vcpu_initialized(unsigned int vcpu_index, void *userdata)
{
    (void)userdata;
    if (vcpu_index == 0) {
        initialize_accelerator();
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
    if (case_kind <= CASE_RESET_CLEAR) {
        command_kind = CRUCIBLE_FAULT_COMMAND_ACCELERATOR_LIFECYCLE;
    } else if (case_kind <= CASE_MEMORY_TRANSFORM) {
        command_kind = CRUCIBLE_FAULT_COMMAND_ACCELERATOR_MEMORY_EVENT;
    } else {
        command_kind = CRUCIBLE_FAULT_COMMAND_ACCELERATOR_SERVICE;
    }
    qemu_plugin_register_crucible_fault_completion_cb(completion, NULL);
    guest_ready = g_byte_array_new();
    qemu_plugin_register_vcpu_tb_trans_cb(id, tb_translate, NULL);
    qemu_plugin_register_atexit_cb(id, at_exit, NULL);
    qemu_plugin_register_vcpu_init_cb(id, vcpu_initialized, NULL);
    return 0;
}
