/*
 * Minimal Linux /init guest for Crucible M9 live verification of M3 QEMU
 * determinism fixes (x86_64 probes: rng, serial, ninep, dirty).
 *
 * Copyright (c) Andyl, Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <unistd.h>

#ifndef RB_POWER_OFF
#define RB_POWER_OFF 0x4321fedc
#endif

enum {
    RNG_SAMPLE_BYTES = 32,
    SERIAL_LINE_LEN = 64,
    SERIAL_LINE_COUNT = 3072, /* 192 KiB >= 128 KiB */
    NINEP_OP_COUNT = 32,
    NINEP_CHECKPOINT_OP = 16,
    NINEP_FILE_BYTES = 4096,
    DIRTY_REGION_BYTES = 4 * 1024 * 1024,
    DIRTY_DMA_BYTES = 16384,
    DIRTY_STRIDE_PAGES = 64,
    DIRTY_MUTATIONS_PER_PHASE = 16,
    MARKER_PAD_ITERS = 512,
};

#define DEFINE_MARKER(fn_name, imm32)             \
    static __attribute__((noinline)) void fn_name(void) \
    {                                             \
        __asm__ __volatile__(                     \
            ".byte 0x0f, 0x1f, 0x84, 0x00\n\t"    \
            ".long " #imm32 "\n\t"                \
            :                                     \
            :                                     \
            : "memory");                          \
    }

DEFINE_MARKER(marker_1, 0xc0100001)
DEFINE_MARKER(marker_2, 0xc0100002)
DEFINE_MARKER(marker_3, 0xc0100003)
DEFINE_MARKER(marker_4, 0xc0100004)

static volatile uint64_t pad_sink;

static void deterministic_pad(uint64_t iterations)
{
    uint64_t acc = 0x51f15eedULL;

    for (uint64_t i = 0; i < iterations; i++) {
        acc = (acc ^ 0x9e3779b97f4a7c15ULL) + (i * 0xbf58476d1ce4e5b9ULL);
        pad_sink = acc;
    }
}

static void emit_marker_and_pad(unsigned int id)
{
    fflush(stdout);
    switch (id) {
    case 1:
        marker_1();
        break;
    case 2:
        marker_2();
        break;
    case 3:
        marker_3();
        break;
    case 4:
        marker_4();
        break;
    default:
        break;
    }
    deterministic_pad(MARKER_PAD_ITERS);
}

static void finish_with_marker(unsigned int final_marker_id)
{
    fflush(stdout);
    switch (final_marker_id) {
    case 1:
        marker_1();
        break;
    case 2:
        marker_2();
        break;
    case 3:
        marker_3();
        break;
    case 4:
        marker_4();
        break;
    default:
        break;
    }
    /* Deterministic spin loop so exact stop at final_marker_raw + 128 hits cleanly. */
    deterministic_pad(100000000ULL);
    sync();
    (void)reboot(RB_POWER_OFF);
}

static uint64_t splitmix64(uint64_t x)
{
    x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
    x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
    return x ^ (x >> 31);
}

static uint64_t fnv1a_64(uint64_t hash, const unsigned char *data, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        hash ^= (uint64_t)data[i];
        hash *= 1099511628211ULL;
    }
    return hash;
}

static int mount_fs(const char *src, const char *target, const char *fstype,
                    const char *opts)
{
    if (mkdir(target, 0755) != 0 && errno != EEXIST) {
        fprintf(stderr, "mkdir(%s) failed: %s\n", target, strerror(errno));
        return -1;
    }
    if (mount(src, target, fstype, 0, opts) != 0 && errno != EBUSY) {
        fprintf(stderr, "mount(%s, %s, %s) failed: %s\n",
                src, target, fstype, strerror(errno));
        return -1;
    }
    return 0;
}

static int read_exact_fd(int fd, unsigned char *buf, size_t len)
{
    size_t offset = 0;

    while (offset < len) {
        ssize_t n = read(fd, buf + offset, len - offset);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (n == 0) {
            errno = EIO;
            return -1;
        }
        offset += (size_t)n;
    }
    return 0;
}

static int pread_exact_fd(int fd, unsigned char *buf, size_t len, off_t pos)
{
    size_t offset = 0;

    while (offset < len) {
        ssize_t n = pread(fd, buf + offset, len - offset, pos + (off_t)offset);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (n == 0) {
            errno = EIO;
            return -1;
        }
        offset += (size_t)n;
    }
    return 0;
}

static int write_exact_fd(int fd, const unsigned char *buf, size_t len)
{
    size_t offset = 0;

    while (offset < len) {
        ssize_t n = write(fd, buf + offset, len - offset);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (n == 0) {
            errno = EIO;
            return -1;
        }
        offset += (size_t)n;
    }
    return 0;
}

static int read_device_bytes(const char *path, unsigned char *buf, size_t len)
{
    int fd = open(path, O_RDONLY);
    int rc;

    if (fd < 0) {
        fprintf(stderr, "open(%s) failed: %s\n", path, strerror(errno));
        return -1;
    }
    rc = read_exact_fd(fd, buf, len);
    close(fd);
    if (rc != 0) {
        fprintf(stderr, "read(%s) failed: %s\n", path, strerror(errno));
    }
    return rc;
}

static void print_hex_kv(const char *key, const unsigned char *buf, size_t len)
{
    static const char digits[] = "0123456789abcdef";

    fputs(key, stdout);
    putchar('=');
    for (size_t i = 0; i < len; i++) {
        putchar(digits[buf[i] >> 4]);
        putchar(digits[buf[i] & 0x0f]);
    }
    putchar('\n');
    fflush(stdout);
}

static int run_probe_rng(void)
{
    unsigned char hwrng_pre[RNG_SAMPLE_BYTES];
    unsigned char hwrng_post[RNG_SAMPLE_BYTES];
    unsigned char urandom_post[RNG_SAMPLE_BYTES];

    if (read_device_bytes("/dev/hwrng", hwrng_pre, sizeof(hwrng_pre)) != 0) {
        return 1;
    }
    print_hex_kv("HWRNG_PRE", hwrng_pre, sizeof(hwrng_pre));

    emit_marker_and_pad(1);

    if (read_device_bytes("/dev/hwrng", hwrng_post, sizeof(hwrng_post)) != 0) {
        return 1;
    }
    print_hex_kv("HWRNG_POST", hwrng_post, sizeof(hwrng_post));

    if (read_device_bytes("/dev/urandom", urandom_post, sizeof(urandom_post)) != 0) {
        return 1;
    }
    print_hex_kv("URANDOM_POST", urandom_post, sizeof(urandom_post));

    puts("PROBE_RNG_DONE=1");
    finish_with_marker(2);
    return 0;
}

static int run_probe_serial(void)
{
    unsigned char line[SERIAL_LINE_LEN + 1];
    size_t total_bytes = 0;

    for (unsigned int i = 0; i < SERIAL_LINE_COUNT; i++) {
        int n = snprintf((char *)line, sizeof(line),
                         "CRUCIBLE_SERIAL_BURST_%05u_0123456789abcdef0123456789abcdef012\n",
                         i);
        if (n != SERIAL_LINE_LEN) {
            fprintf(stderr, "unexpected serial burst line length %d\n", n);
            return 1;
        }
        if (write_exact_fd(STDOUT_FILENO, line, SERIAL_LINE_LEN) != 0) {
            fprintf(stderr, "serial burst write failed at %u: %s\n",
                    i, strerror(errno));
            return 1;
        }
        total_bytes += SERIAL_LINE_LEN;
    }

    printf("SERIAL_BURST_BYTES=%zu\n", total_bytes);
    puts("PROBE_SERIAL_DONE=1");
    finish_with_marker(1);
    return 0;
}

static void fill_ninep_payload(unsigned char *buf, size_t len, unsigned int op_index)
{
    uint64_t state = 0x4352395000000000ULL | (uint64_t)op_index;

    for (size_t offset = 0; offset < len; offset += sizeof(uint64_t)) {
        uint64_t word = splitmix64(state + (uint64_t)offset);
        memcpy(buf + offset, &word, sizeof(word));
    }
}

static int run_probe_ninep(void)
{
    unsigned char write_buf[NINEP_FILE_BYTES];
    unsigned char read_buf[NINEP_FILE_BYTES];
    uint64_t all_hash = 14695981039346656037ULL;

    if (mkdir("/mnt", 0755) != 0 && errno != EEXIST) {
        fprintf(stderr, "mkdir(/mnt) failed: %s\n", strerror(errno));
        return 1;
    }
    if (mount_fs("crucible_m9", "/mnt/p9", "9p",
                 "trans=virtio,version=9p2000.L,msize=65536,cache=none") != 0) {
        return 1;
    }

    for (unsigned int i = 0; i < NINEP_OP_COUNT; i++) {
        char path[64];
        struct stat st;
        int fd;
        uint64_t file_hash;

        snprintf(path, sizeof(path), "/mnt/p9/op-%02u.bin", i);
        fill_ninep_payload(write_buf, sizeof(write_buf), i);

        fd = open(path, O_CREAT | O_RDWR | O_TRUNC, 0644);
        if (fd < 0) {
            fprintf(stderr, "9p create %s failed: %s\n", path, strerror(errno));
            return 1;
        }
        if (write_exact_fd(fd, write_buf, sizeof(write_buf)) != 0) {
            fprintf(stderr, "9p write %s failed: %s\n", path, strerror(errno));
            close(fd);
            return 1;
        }
        if (fstat(fd, &st) != 0 || st.st_size != NINEP_FILE_BYTES) {
            fprintf(stderr, "9p fstat %s mismatch (size=%lld): %s\n",
                    path, (long long)st.st_size, strerror(errno));
            close(fd);
            return 1;
        }
        memset(read_buf, 0, sizeof(read_buf));
        if (pread_exact_fd(fd, read_buf, sizeof(read_buf), 0) != 0) {
            fprintf(stderr, "9p pread %s failed: %s\n", path, strerror(errno));
            close(fd);
            return 1;
        }
        close(fd);

        if (memcmp(write_buf, read_buf, sizeof(write_buf)) != 0) {
            fprintf(stderr, "9p payload verification failed for %s\n", path);
            return 1;
        }
        if (stat(path, &st) != 0 || st.st_size != NINEP_FILE_BYTES) {
            fprintf(stderr, "9p stat %s mismatch (size=%lld): %s\n",
                    path, (long long)st.st_size, strerror(errno));
            return 1;
        }

        file_hash = fnv1a_64(14695981039346656037ULL, read_buf, sizeof(read_buf));
        all_hash = fnv1a_64(all_hash, (const unsigned char *)&file_hash,
                            sizeof(file_hash));
        printf("NINEP_FILE_HASH_%02u=%016" PRIx64 "\n", i, file_hash);

        if (i + 1 == NINEP_CHECKPOINT_OP) {
            printf("NINEP_MID_HASH=%016" PRIx64 "\n", all_hash);
            emit_marker_and_pad(1);
        }
    }

    printf("NINEP_ALL_HASH=%016" PRIx64 "\n", all_hash);
    puts("PROBE_NINEP_DONE=1");
    finish_with_marker(2);
    return 0;
}

static int run_probe_dirty(void)
{
    unsigned char *region;
    void *dma_raw = NULL;
    unsigned char *dma_buf;
    int blk_fd;
    uint64_t checksum = 14695981039346656037ULL;

    region = mmap(NULL, DIRTY_REGION_BYTES, PROT_READ | PROT_WRITE,
                  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (region == MAP_FAILED) {
        fprintf(stderr, "mmap failed: %s\n", strerror(errno));
        return 1;
    }
    /* Pre-fault all pages before T1 so T2..T4 dirty only explicit mutations. */
    for (size_t off = 0; off < DIRTY_REGION_BYTES; off += 4096) {
        uint64_t init_word = splitmix64(0x10000000ULL + (uint64_t)off);
        memcpy(region + off, &init_word, sizeof(init_word));
    }

    if (posix_memalign(&dma_raw, 4096, DIRTY_DMA_BYTES) != 0 || !dma_raw) {
        fprintf(stderr, "posix_memalign failed\n");
        return 1;
    }
    dma_buf = dma_raw;
    memset(dma_buf, 0xa5, DIRTY_DMA_BYTES);

    blk_fd = open("/dev/vda", O_RDONLY | O_DIRECT);
    if (blk_fd < 0) {
        blk_fd = open("/dev/vda", O_RDONLY);
    }
    if (blk_fd < 0) {
        fprintf(stderr, "open(/dev/vda) failed: %s\n", strerror(errno));
        return 1;
    }

    puts("DIRTY_PHASE=0");
    emit_marker_and_pad(1);

    for (unsigned int phase = 0; phase < 3; phase++) {
        off_t blk_offset = (off_t)phase * 65536;

        for (unsigned int k = 0; k < DIRTY_MUTATIONS_PER_PHASE; k++) {
            size_t page_idx = (size_t)k * DIRTY_STRIDE_PAGES + phase;
            size_t byte_off = page_idx * 4096;
            uint64_t val = splitmix64(
                ((uint64_t)(phase + 1) << 32) | (uint64_t)page_idx);
            memcpy(region + byte_off, &val, sizeof(val));
            checksum = fnv1a_64(checksum, region + byte_off, sizeof(val));
        }

        if (pread_exact_fd(blk_fd, dma_buf, DIRTY_DMA_BYTES, blk_offset) != 0) {
            fprintf(stderr, "virtio-blk pread phase=%u failed: %s\n",
                    phase, strerror(errno));
            close(blk_fd);
            return 1;
        }
        checksum = fnv1a_64(checksum, dma_buf, DIRTY_DMA_BYTES);

        if (phase < 2) {
            emit_marker_and_pad(phase + 2);
        }
    }

    close(blk_fd);
    printf("DIRTY_CHECKSUM=%016" PRIx64 "\n", checksum);
    puts("PROBE_DIRTY_DONE=1");
    finish_with_marker(4);
    return 0;
}

static int parse_probe_name(char *out, size_t out_len)
{
    char cmdline[4096];
    int fd = open("/proc/cmdline", O_RDONLY);
    ssize_t n;
    const char *cursor;

    if (fd < 0) {
        fprintf(stderr, "open(/proc/cmdline) failed: %s\n", strerror(errno));
        return -1;
    }
    n = read(fd, cmdline, sizeof(cmdline) - 1);
    close(fd);
    if (n <= 0) {
        fprintf(stderr, "read(/proc/cmdline) failed\n");
        return -1;
    }
    cmdline[n] = '\0';

    cursor = strstr(cmdline, "probe=");
    if (!cursor) {
        fprintf(stderr, "missing probe= on /proc/cmdline: %s\n", cmdline);
        return -1;
    }
    cursor += strlen("probe=");
    size_t i = 0;
    while (cursor[i] != '\0' && cursor[i] != ' ' && cursor[i] != '\n' &&
           cursor[i] != '\t') {
        if (i + 1 >= out_len) {
            return -1;
        }
        out[i] = cursor[i];
        i++;
    }
    out[i] = '\0';
    return i > 0 ? 0 : -1;
}

int main(void)
{
    char probe_name[32];
    int rc = 1;

    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stderr, NULL, _IONBF, 0);

    if (mount_fs("proc", "/proc", "proc", "") != 0 ||
        mount_fs("sysfs", "/sys", "sysfs", "") != 0 ||
        mount_fs("devtmpfs", "/dev", "devtmpfs", "") != 0) {
        goto done;
    }

    if (parse_probe_name(probe_name, sizeof(probe_name)) != 0) {
        goto done;
    }

    if (strcmp(probe_name, "rng") == 0) {
        rc = run_probe_rng();
    } else if (strcmp(probe_name, "serial") == 0) {
        rc = run_probe_serial();
    } else if (strcmp(probe_name, "ninep") == 0) {
        rc = run_probe_ninep();
    } else if (strcmp(probe_name, "dirty") == 0) {
        rc = run_probe_dirty();
    } else {
        fprintf(stderr, "unknown probe=%s\n", probe_name);
    }

done:
    if (rc != 0) {
        puts("PROBE_FAILED=1");
        fflush(stdout);
        sync();
        (void)reboot(RB_POWER_OFF);
    }
    return rc;
}
