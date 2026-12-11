/*
 * Crucible M9 live verification plugin for M3 QEMU determinism fixes.
 *
 * Supports:
 * - exact raw-icount boundaries with optional fingerprint digest capture
 *   (qemu_plugin_crucible_capture_fingerprint_digests) and vmstop pause;
 * - read-only x86_64 and AArch64 guest marker discovery for self-calibrating
 *   exact boundary coordinates without hardcoded icounts;
 * - optional synchronous virtio-9p PDU forwarding over a host Unix socket via
 *   qemu_plugin_register_9p_cb so next_crucible_9p_request_id continuity can
 *   be observed across VMState checkpoint/restore.
 *
 * Copyright (c) Andyl, Inc.
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include <errno.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <qemu/qemu-plugin.h>
#include "phase2-qemu-fault-manifest-bindings.h"

QEMU_PLUGIN_EXPORT int qemu_plugin_version = QEMU_PLUGIN_VERSION;

enum {
    MAX_STOPS = 16,
    NINEP_MAX_MESSAGE = 1024 * 1024,
};

typedef struct StopSpec {
    uint64_t icount;
    bool capture_fp;
    bool vmstop;
    bool triggered;
    bool completed;
} StopSpec;

static StopSpec stops[MAX_STOPS];
static size_t stop_count;
static size_t next_stop_idx;

static bool discover_markers;
static bool has_shutdown_marker;
static uint32_t shutdown_marker_id;
static bool target_is_aarch64;

static int ninep_fd = -1;
static uint32_t ninep_pending_req_id;
static bool ninep_has_response;
static uint8_t *ninep_resp_buf;
static size_t ninep_resp_cap;
static size_t ninep_resp_len;

static void format_hex(char *dst, const uint8_t *src, size_t len)
{
    static const char digits[] = "0123456789abcdef";

    for (size_t i = 0; i < len; i++) {
        dst[i * 2] = digits[src[i] >> 4];
        dst[i * 2 + 1] = digits[src[i] & 0x0f];
    }
    dst[len * 2] = '\0';
}

static int parse_u64_strict(const char *text, uint64_t *out)
{
    char *end = NULL;
    unsigned long long val;

    if (!text || *text == '\0') {
        return -1;
    }
    errno = 0;
    val = strtoull(text, &end, 0);
    if (errno != 0 || !end || *end != '\0') {
        return -1;
    }
    *out = (uint64_t)val;
    return 0;
}

static int add_or_update_stop(uint64_t icount, bool set_fp, bool set_vmstop)
{
    size_t insert_at = stop_count;

    if (icount == 0) {
        return -1;
    }

    for (size_t i = 0; i < stop_count; i++) {
        if (stops[i].icount == icount) {
            if (set_fp) {
                stops[i].capture_fp = true;
            }
            if (set_vmstop) {
                stops[i].vmstop = true;
            }
            return 0;
        }
        if (stops[i].icount > icount && insert_at == stop_count) {
            insert_at = i;
        }
    }

    if (stop_count >= MAX_STOPS) {
        return -1;
    }

    if (insert_at < stop_count) {
        memmove(&stops[insert_at + 1], &stops[insert_at],
                (stop_count - insert_at) * sizeof(stops[0]));
    }
    stops[insert_at].icount = icount;
    stops[insert_at].capture_fp = set_fp;
    stops[insert_at].vmstop = set_vmstop;
    stops[insert_at].triggered = false;
    stops[insert_at].completed = false;
    stop_count++;
    return 0;
}

static int parse_stop_list(const char *value, bool set_fp, bool set_vmstop)
{
    const char *cursor = value;

    if (!cursor || *cursor == '\0') {
        return 0;
    }

    while (*cursor != '\0') {
        const char *sep = strchr(cursor, ':');
        char token[64];
        size_t len = sep ? (size_t)(sep - cursor) : strlen(cursor);
        uint64_t icount = 0;

        if (len == 0 || len >= sizeof(token)) {
            return -1;
        }
        memcpy(token, cursor, len);
        token[len] = '\0';
        if (parse_u64_strict(token, &icount) != 0) {
            return -1;
        }
        if (add_or_update_stop(icount, set_fp, set_vmstop) != 0) {
            return -1;
        }
        if (!sep) {
            break;
        }
        cursor = sep + 1;
    }

    return 0;
}

static uint64_t observer_ceiling(void *opaque)
{
    (void)opaque;

    while (next_stop_idx < stop_count && stops[next_stop_idx].completed) {
        next_stop_idx++;
    }
    if (next_stop_idx >= stop_count) {
        return UINT64_MAX;
    }
    return stops[next_stop_idx].icount;
}

static void observer_icount(uint64_t raw, void *opaque)
{
    (void)opaque;

    while (next_stop_idx < stop_count && stops[next_stop_idx].completed) {
        next_stop_idx++;
    }
    if (next_stop_idx >= stop_count) {
        return;
    }
    if (raw == stops[next_stop_idx].icount && !stops[next_stop_idx].triggered) {
        stops[next_stop_idx].triggered = true;
        if (qemu_plugin_request_control_boundary() != 0) {
            fprintf(stderr,
                    "CRUCIBLE_PLUGIN_ERROR stage=request_control_boundary raw=%" PRIu64 "\n",
                    raw);
            fflush(stderr);
            qemu_plugin_request_shutdown(42);
        }
    }
}

static void handle_control_boundary(unsigned int vcpu, uint64_t raw, void *opaque)
{
    size_t matched = stop_count;
    int64_t tick = qemu_plugin_sim_tick_observed();

    (void)opaque;

    for (size_t i = 0; i < stop_count; i++) {
        if (stops[i].icount == raw) {
            matched = i;
            break;
        }
    }
    if (matched == stop_count) {
        fprintf(stderr,
                "CRUCIBLE_PLUGIN_ERROR stage=unexpected_boundary vcpu=%u raw=%" PRIu64 "\n",
                vcpu, raw);
        fflush(stderr);
        qemu_plugin_request_shutdown(41);
        return;
    }

    if (stops[matched].capture_fp) {
        struct qemu_plugin_crucible_fingerprint_digests digests;
        char ram_hex[65];
        char dev_hex[65];
        int rc = qemu_plugin_crucible_capture_fingerprint_digests(&digests);

        if (rc != 0) {
            fprintf(stderr,
                    "CRUCIBLE_FP_ERROR idx=%zu vcpu=%u raw=%" PRIu64 " rc=%d\n",
                    matched, vcpu, raw, rc);
            fflush(stderr);
            qemu_plugin_request_shutdown(43);
            return;
        }
        format_hex(ram_hex, digests.ram_digest, sizeof(digests.ram_digest));
        format_hex(dev_hex, digests.device_digest, sizeof(digests.device_digest));
        fprintf(stderr,
                "CRUCIBLE_FP idx=%zu vcpu=%u raw=%" PRIu64 " tick=%" PRId64
                " ram_digest=%s ram_bytes=%" PRIu64 " ram_dirty_pages=%" PRIu64
                " device_digest=%s device_bytes=%" PRIu64
                " device_schema_sections=%" PRIu64 "\n",
                matched, vcpu, raw, tick,
                ram_hex, digests.ram_bytes, digests.ram_dirty_pages,
                dev_hex, digests.device_bytes, digests.device_schema_sections);
        fflush(stderr);
    }

    if (stops[matched].vmstop) {
        int status = qemu_plugin_request_vmstop();

        fprintf(stderr,
                "CRUCIBLE_VMSTOP idx=%zu vcpu=%u raw=%" PRIu64 " tick=%" PRId64
                " status=%d\n",
                matched, vcpu, raw, tick, status);
        fflush(stderr);
        if (status != 0) {
            qemu_plugin_request_shutdown(44);
            return;
        }
    }

    stops[matched].completed = true;
    if (next_stop_idx == matched) {
        next_stop_idx++;
    }
}

static void on_marker_exec(unsigned int vcpu, void *userdata)
{
    uint32_t marker_id = (uint32_t)(uintptr_t)userdata;
    uint64_t raw = qemu_plugin_icount_raw();

    fprintf(stderr, "CRUCIBLE_MARKER id=%" PRIu32 " vcpu=%u raw=%" PRIu64 "\n",
            marker_id, vcpu, raw);
    fflush(stderr);

    if (has_shutdown_marker && marker_id == shutdown_marker_id) {
        qemu_plugin_request_shutdown(0);
    }
}

static void on_tb_trans(struct qemu_plugin_tb *tb, void *userdata)
{
    size_t count = qemu_plugin_tb_n_insns(tb);

    (void)userdata;

    for (size_t i = 0; i < count; i++) {
        struct qemu_plugin_insn *insn = qemu_plugin_tb_get_insn(tb, i);
        uint8_t bytes[16];
        size_t size = qemu_plugin_insn_size(insn);

        if (size == 0 || size > sizeof(bytes)) {
            continue;
        }
        if (qemu_plugin_insn_data(insn, bytes, size) != size) {
            continue;
        }

        if (!target_is_aarch64 && size == 8 &&
            bytes[0] == 0x0f && bytes[1] == 0x1f &&
            bytes[2] == 0x84 && bytes[3] == 0x00) {
            uint32_t imm = (uint32_t)bytes[4] |
                           ((uint32_t)bytes[5] << 8) |
                           ((uint32_t)bytes[6] << 16) |
                           ((uint32_t)bytes[7] << 24);
            if ((imm & 0xffff0000u) == 0xc0100000u) {
                uint32_t marker_id = imm & 0xffffu;
                qemu_plugin_register_vcpu_insn_exec_cb(
                    insn, on_marker_exec, QEMU_PLUGIN_CB_NO_REGS,
                    (void *)(uintptr_t)marker_id);
            }
        } else if (target_is_aarch64 && size == 4) {
            uint32_t word = (uint32_t)bytes[0] |
                            ((uint32_t)bytes[1] << 8) |
                            ((uint32_t)bytes[2] << 16) |
                            ((uint32_t)bytes[3] << 24);
            /* Match `movz xzr, #0xc0XX` (architectural no-op writing XZR). */
            if ((word & 0xffe0001fu) == 0xd280001fu) {
                uint32_t imm16 = (word >> 5) & 0xffffu;
                if ((imm16 & 0xff00u) == 0xc000u) {
                    uint32_t marker_id = imm16 & 0xffu;
                    qemu_plugin_register_vcpu_insn_exec_cb(
                        insn, on_marker_exec, QEMU_PLUGIN_CB_NO_REGS,
                        (void *)(uintptr_t)marker_id);
                }
            }
        }
    }
}

static int send_all(int fd, const void *buf, size_t len)
{
    const uint8_t *cursor = buf;

    while (len > 0) {
        ssize_t n = send(fd, cursor, len, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (n == 0) {
            return -1;
        }
        cursor += (size_t)n;
        len -= (size_t)n;
    }
    return 0;
}

static int recv_all(int fd, void *buf, size_t len)
{
    uint8_t *cursor = buf;

    while (len > 0) {
        ssize_t n = recv(fd, cursor, len, 0);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (n == 0) {
            return -1;
        }
        cursor += (size_t)n;
        len -= (size_t)n;
    }
    return 0;
}

static void put_le32(uint8_t out[4], uint32_t value)
{
    out[0] = (uint8_t)(value & 0xffu);
    out[1] = (uint8_t)((value >> 8) & 0xffu);
    out[2] = (uint8_t)((value >> 16) & 0xffu);
    out[3] = (uint8_t)((value >> 24) & 0xffu);
}

static uint32_t get_le32(const uint8_t in[4])
{
    return (uint32_t)in[0] |
           ((uint32_t)in[1] << 8) |
           ((uint32_t)in[2] << 16) |
           ((uint32_t)in[3] << 24);
}

static void ninep_burst_start(void *userdata)
{
    (void)userdata;
}

static void ninep_burst_done(void *userdata)
{
    (void)userdata;
}

static int ninep_submit(uint32_t request_id,
                        const uint8_t *data,
                        size_t len,
                        size_t response_capacity,
                        void *userdata)
{
    uint8_t hdr[12];
    uint8_t resp_hdr[4];
    uint32_t resp_len;

    (void)userdata;

    if (ninep_fd < 0 || !data || len == 0 || len > NINEP_MAX_MESSAGE ||
        response_capacity > NINEP_MAX_MESSAGE) {
        return -1;
    }

    put_le32(hdr, request_id);
    put_le32(hdr + 4, (uint32_t)len);
    put_le32(hdr + 8, (uint32_t)response_capacity);
    if (send_all(ninep_fd, hdr, sizeof(hdr)) != 0 ||
        send_all(ninep_fd, data, len) != 0) {
        return -1;
    }

    if (recv_all(ninep_fd, resp_hdr, sizeof(resp_hdr)) != 0) {
        return -1;
    }
    resp_len = get_le32(resp_hdr);
    if (resp_len == 0 || resp_len > response_capacity ||
        resp_len > NINEP_MAX_MESSAGE) {
        return -1;
    }

    if (resp_len > ninep_resp_cap) {
        uint8_t *grown = realloc(ninep_resp_buf, resp_len);
        if (!grown) {
            return -1;
        }
        ninep_resp_buf = grown;
        ninep_resp_cap = resp_len;
    }
    if (recv_all(ninep_fd, ninep_resp_buf, resp_len) != 0) {
        return -1;
    }

    ninep_pending_req_id = request_id;
    ninep_resp_len = resp_len;
    ninep_has_response = true;
    return 0;
}

static int64_t ninep_poll(uint32_t request_id,
                          uint8_t *data,
                          size_t capacity,
                          void *userdata)
{
    (void)userdata;

    if (!ninep_has_response || ninep_pending_req_id != request_id ||
        ninep_resp_len > capacity) {
        return -1;
    }
    memcpy(data, ninep_resp_buf, ninep_resp_len);
    ninep_has_response = false;
    return (int64_t)ninep_resp_len;
}

static int connect_ninep_socket(const char *path)
{
    struct sockaddr_un addr;
    int fd;

    if (!path || strlen(path) >= sizeof(addr.sun_path)) {
        return -1;
    }
    fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        return -1;
    }
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, path, strlen(path) + 1);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static void on_plugin_exit(void *userdata)
{
    (void)userdata;

    if (ninep_fd >= 0) {
        close(ninep_fd);
        ninep_fd = -1;
    }
    free(ninep_resp_buf);
    ninep_resp_buf = NULL;
    ninep_resp_cap = 0;
}

QEMU_PLUGIN_EXPORT int qemu_plugin_install(qemu_plugin_id_t id,
                                           const qemu_info_t *info,
                                           int argc, char **argv)
{
    const char *ninep_sock = NULL;

    target_is_aarch64 =
        info && info->target_name && strcmp(info->target_name, "aarch64") == 0;

    for (int i = 0; i < argc; i++) {
        const char *arg = argv[i];

        if (strncmp(arg, "stops=", 6) == 0) {
            if (parse_stop_list(arg + 6, false, false) != 0) {
                fprintf(stderr, "invalid stops= argument: %s\n", arg);
                return -1;
            }
        } else if (strncmp(arg, "fp_stops=", 9) == 0) {
            if (parse_stop_list(arg + 9, true, false) != 0) {
                fprintf(stderr, "invalid fp_stops= argument: %s\n", arg);
                return -1;
            }
        } else if (strncmp(arg, "vmstops=", 8) == 0) {
            if (parse_stop_list(arg + 8, false, true) != 0) {
                fprintf(stderr, "invalid vmstops= argument: %s\n", arg);
                return -1;
            }
        } else if (strcmp(arg, "discover_markers=1") == 0) {
            discover_markers = true;
        } else if (strcmp(arg, "discover_markers=0") == 0) {
            discover_markers = false;
        } else if (strncmp(arg, "shutdown_marker=", 16) == 0) {
            uint64_t val = 0;
            if (parse_u64_strict(arg + 16, &val) != 0 || val > UINT32_MAX) {
                fprintf(stderr, "invalid shutdown_marker= argument: %s\n", arg);
                return -1;
            }
            has_shutdown_marker = true;
            shutdown_marker_id = (uint32_t)val;
        } else if (strncmp(arg, "ninep_sock=", 11) == 0) {
            ninep_sock = arg + 11;
        } else {
            fprintf(stderr, "unknown plugin argument: %s\n", arg);
            return -1;
        }
    }

    if (stop_count > 0) {
        /* Bind a deterministic nonzero process generation and seal all realized
         * fault manifests just like a production Crucible launch so QEMU selects
         * CRUCIBLE_FAULT_VMSTATE_PROFILE_COMPLETE across checkpoint/restore. */
        int rc = qemu_plugin_crucible_lifecycle_set_process_generation(1);
        const char *binding_error;

        if (rc != 0) {
            fprintf(stderr, "failed to bind lifecycle process generation: %d\n", rc);
            return -1;
        }
        binding_error = crucible_test_bind_all_fault_manifests();
        if (binding_error) {
            fprintf(stderr, "failed to bind fault manifests: %s\n", binding_error);
            return -1;
        }
        qemu_plugin_register_sim_shmem_observer_cb(
            observer_icount, observer_ceiling, NULL);
        qemu_plugin_register_control_boundary_cb(
            handle_control_boundary, NULL);
    }

    if (discover_markers) {
        qemu_plugin_register_vcpu_tb_trans_cb(id, on_tb_trans, NULL);
    }

    if (ninep_sock) {
        ninep_fd = connect_ninep_socket(ninep_sock);
        if (ninep_fd < 0) {
            fprintf(stderr, "failed to connect ninep_sock=%s: %s\n",
                    ninep_sock, strerror(errno));
            return -1;
        }
        qemu_plugin_register_9p_cb(
            ninep_burst_start, ninep_submit, ninep_poll, ninep_burst_done, NULL);
    }

    qemu_plugin_register_atexit_cb(id, on_plugin_exit, NULL);
    return 0;
}
