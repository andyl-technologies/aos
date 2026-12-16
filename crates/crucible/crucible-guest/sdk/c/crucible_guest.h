/*
 * Zero-dependency idiomatic C99/C11 SDK for Crucible white-box guest workloads.
 *
 * Wraps the static `crucible-guest` executable over POSIX pipes so C/C++
 * workloads (including minimal PID 1 init binaries) can register and query
 * typed selectables, emit lifecycle and observational markers, and request
 * seeded app-controlled randomness without duplicating the binary wire codec.
 *
 * All session state lives inside the opaque `crucible_client_t *` handle; no
 * hidden global mutable state is required. Options structs provide both
 * designated-initializer macros (`CRUCIBLE_*_OPTS_INIT`) and `*_init()`
 * functions so callers can write clean C99/C11 code.
 *
 * When running outside Crucible, a default client validates every declaration
 * eagerly and falls back to declared defaults, no-op markers, and
 * `/dev/urandom`.
 */

#ifndef CRUCIBLE_GUEST_H
#define CRUCIBLE_GUEST_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Length of a canonical lowercase hex discrete alternative ID (excluding NUL). */
#define CRUCIBLE_ALT_ID_HEX_LEN 64U

/** Buffer size required to store a NUL-terminated discrete alternative ID. */
#define CRUCIBLE_ALT_ID_BUF_LEN 65U

/** Maximum byte width of a single random_bytes request. */
#define CRUCIBLE_MAX_RANDOM_WIDTH 8U

/** Default stream tag used when a NULL or empty tag is passed to random calls. */
#define CRUCIBLE_DEFAULT_RANDOM_STREAM_TAG "crucible-guest"

/** Status codes returned by Crucible guest SDK functions. */
typedef enum crucible_status {
    CRUCIBLE_OK = 0,
    CRUCIBLE_ERR_INVALID_ARG = 1,
    CRUCIBLE_ERR_UNKNOWN_SELECTABLE = 2,
    CRUCIBLE_ERR_DUPLICATE_SELECTABLE = 3,
    CRUCIBLE_ERR_KIND_MISMATCH = 4,
    CRUCIBLE_ERR_TRANSPORT = 5,
    CRUCIBLE_ERR_INVALID_REPLY = 6,
    CRUCIBLE_ERR_ALLOC = 7
} crucible_status_t;

/** Options passed to crucible_client_create. */
typedef struct crucible_client_options {
    /**
     * Explicit path to the `crucible-guest` executable. When NULL or empty,
     * the client checks `CRUCIBLE_GUEST_BIN`, `PATH`, `/bin/crucible-guest`,
     * and `/crucible-guest`.
     */
    const char *binary_path;
    /**
     * When false (default), missing binaries or non-zero exits outside
     * Crucible fall back to declared defaults, no-op markers, and
     * `/dev/urandom`. When true, transport failures return
     * CRUCIBLE_ERR_TRANSPORT.
     */
    bool strict;
    /**
     * When true, forces local fallback mode immediately without consulting
     * `CRUCIBLE_GUEST_DISABLE` or invoking `crucible-guest`.
     */
    bool force_fallback;
    /**
     * When true, ignores the `CRUCIBLE_GUEST_DISABLE` environment variable.
     */
    bool ignore_disable_env;
} crucible_client_options_t;

/** Designated-initializer default for crucible_client_options_t. */
#define CRUCIBLE_CLIENT_OPTIONS_INIT \
    { NULL, false, false, false }

/** Options for crucible_register_bool. */
typedef struct crucible_bool_opts {
    bool default_value;
} crucible_bool_opts_t;

/** Designated-initializer default for crucible_bool_opts_t. */
#define CRUCIBLE_BOOL_OPTS_INIT \
    { false }

/** Options for crucible_register_u64. */
typedef struct crucible_u64_opts {
    uint64_t min;
    uint64_t max;
    uint64_t step;
    uint64_t default_value;
    /** Optional physical unit label (NULL or "" means dimensionless). */
    const char *unit;
} crucible_u64_opts_t;

/** Designated-initializer default for crucible_u64_opts_t (step defaults to 1). */
#define CRUCIBLE_U64_OPTS_INIT \
    { 0U, 0U, 1U, 0U, NULL }

/** One discrete alternative ID/label pair. */
typedef struct crucible_discrete_alt {
    /** 64-character hexadecimal alternative identifier. */
    const char *id;
    /** Non-empty human-readable label. */
    const char *label;
} crucible_discrete_alt_t;

/** Options for crucible_register_discrete. */
typedef struct crucible_discrete_opts {
    const char *default_id;
    const crucible_discrete_alt_t *alternatives;
    size_t alternative_count;
} crucible_discrete_opts_t;

/** Designated-initializer default for crucible_discrete_opts_t. */
#define CRUCIBLE_DISCRETE_OPTS_INIT \
    { NULL, NULL, 0U }

/** Concrete value kind of a group member declaration or result. */
typedef enum crucible_value_kind {
    CRUCIBLE_VALUE_BOOL = 1,
    CRUCIBLE_VALUE_U64 = 2,
    CRUCIBLE_VALUE_DISCRETE = 3
} crucible_value_kind_t;

/** Declaration of one typed member inside an atomic guest choice group. */
typedef struct crucible_group_member {
    crucible_value_kind_t kind;
    const char *name;
    union {
        crucible_bool_opts_t boolean;
        crucible_u64_opts_t u64;
        crucible_discrete_opts_t discrete;
    } spec;
} crucible_group_member_t;

/** Options for crucible_register_group. */
typedef struct crucible_group_opts {
    const char *node;
    const char *adapter;
    uint32_t version;
    const crucible_group_member_t *members;
    size_t member_count;
} crucible_group_opts_t;

/** Designated-initializer default for crucible_group_opts_t (version defaults to 1). */
#define CRUCIBLE_GROUP_OPTS_INIT \
    { NULL, NULL, 1U, NULL, 0U }

/** One validated member value returned by crucible_choose_group. */
typedef struct crucible_group_value {
    crucible_value_kind_t kind;
    bool bool_val;
    uint64_t u64_val;
    char discrete_id[CRUCIBLE_ALT_ID_BUF_LEN];
} crucible_group_value_t;

/** One key/value detail attached to a diagnostic event marker. */
typedef struct crucible_kv {
    const char *key;
    const char *value;
} crucible_kv_t;

/** Opaque Crucible guest client handle. */
typedef struct crucible_client crucible_client_t;

/** Returns a static human-readable string describing a status code. */
const char *crucible_strerror(crucible_status_t status);

/** Initializes a crucible_client_options_t struct to default values. */
void crucible_client_options_init(crucible_client_options_t *opts);

/** Initializes a crucible_u64_opts_t struct to default values (step = 1). */
void crucible_u64_opts_init(crucible_u64_opts_t *opts);

/** Initializes a crucible_group_opts_t struct to default values (version = 1). */
void crucible_group_opts_init(crucible_group_opts_t *opts);

/**
 * Allocates and initializes a new guest client.
 * Passing NULL uses default options (auto-discovered binary, fallback enabled).
 * Caller owns the returned handle and must free it with crucible_client_destroy.
 * Returns NULL only on allocation failure.
 */
crucible_client_t *crucible_client_create(const crucible_client_options_t *opts);

/** Releases all memory owned by a guest client. Passing NULL is a no-op. */
void crucible_client_destroy(crucible_client_t *client);

/** Returns true when the client has latched into outside-Crucible fallback mode. */
bool crucible_client_is_fallback_active(const crucible_client_t *client);

/** Returns the next monotonic registration sequence number. */
uint64_t crucible_client_next_register_sequence(const crucible_client_t *client);

/** Returns the next monotonic selection-request sequence number. */
uint64_t crucible_client_next_request_sequence(const crucible_client_t *client);

/* --- Lifecycle --- */

crucible_status_t crucible_setup_complete(crucible_client_t *client);
crucible_status_t crucible_test_done(crucible_client_t *client);

/* --- Observational markers --- */

crucible_status_t crucible_event(
    crucible_client_t *client,
    const char *name,
    const crucible_kv_t *details,
    size_t detail_count);

crucible_status_t crucible_coverage(
    crucible_client_t *client,
    const char *point);

crucible_status_t crucible_assert_always(
    crucible_client_t *client,
    const char *id,
    const char *message,
    bool condition);

crucible_status_t crucible_assert_sometimes(
    crucible_client_t *client,
    const char *id,
    const char *message,
    bool condition);

crucible_status_t crucible_reachable(
    crucible_client_t *client,
    const char *id,
    const char *message);

crucible_status_t crucible_unreachable(
    crucible_client_t *client,
    const char *id,
    const char *message);

/* --- Typed selectables --- */

crucible_status_t crucible_register_bool(
    crucible_client_t *client,
    const char *id,
    const crucible_bool_opts_t *opts);

crucible_status_t crucible_choose_bool(
    crucible_client_t *client,
    const char *id,
    const char *instance,
    bool *out_value);

crucible_status_t crucible_register_u64(
    crucible_client_t *client,
    const char *id,
    const crucible_u64_opts_t *opts);

crucible_status_t crucible_choose_u64(
    crucible_client_t *client,
    const char *id,
    const char *instance,
    uint64_t *out_value);

crucible_status_t crucible_register_discrete(
    crucible_client_t *client,
    const char *id,
    const crucible_discrete_opts_t *opts);

crucible_status_t crucible_choose_discrete(
    crucible_client_t *client,
    const char *id,
    const char *instance,
    char out_id[CRUCIBLE_ALT_ID_BUF_LEN]);

crucible_status_t crucible_register_group(
    crucible_client_t *client,
    const char *id,
    const crucible_group_opts_t *opts);

/**
 * Queries a registered choice group and writes validated member values into
 * `out_values` in the exact order passed to crucible_register_group.
 * `value_count` must equal the group's registered member_count.
 */
crucible_status_t crucible_choose_group(
    crucible_client_t *client,
    const char *id,
    const char *instance,
    crucible_group_value_t *out_values,
    size_t value_count);

/* --- App-controlled randomness --- */

crucible_status_t crucible_random_bytes(
    crucible_client_t *client,
    uint8_t *out_bytes,
    size_t width,
    const char *stream_tag);

crucible_status_t crucible_random_u64(
    crucible_client_t *client,
    const char *stream_tag,
    uint64_t *out_value);

#ifdef __cplusplus
}
#endif

#endif /* CRUCIBLE_GUEST_H */
