#define _POSIX_C_SOURCE 200809L

#include "crucible_guest.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define CG_MAX_IDENTIFIER_LEN 128U
#define CG_OUTPUT_CAPACITY 8192U

typedef struct cg_scalar_entry {
    char *id;
    crucible_value_kind_t kind;
    bool default_bool;
    uint64_t default_u64;
    uint64_t min;
    uint64_t max;
    uint64_t step;
    char default_disc[CRUCIBLE_ALT_ID_BUF_LEN];
    char **alt_ids;
    size_t alt_count;
} cg_scalar_entry_t;

typedef struct cg_group_member_stored {
    char *name;
    char *cli_spec;
    crucible_value_kind_t kind;
    bool default_bool;
    uint64_t default_u64;
    uint64_t min;
    uint64_t max;
    uint64_t step;
    char default_disc[CRUCIBLE_ALT_ID_BUF_LEN];
    char **alt_ids;
    size_t alt_count;
} cg_group_member_stored_t;

typedef struct cg_group_entry {
    char *id;
    char *node;
    char *adapter;
    uint32_t version;
    cg_group_member_stored_t *members;
    size_t member_count;
} cg_group_entry_t;

struct crucible_client {
    char *binary_path;
    bool strict;
    bool fallback_active;
    uint64_t next_register_seq;
    uint64_t next_request_seq;
    cg_scalar_entry_t *scalars;
    size_t scalar_count;
    size_t scalar_cap;
    cg_group_entry_t *groups;
    size_t group_count;
    size_t group_cap;
};

static char *cg_strdup(const char *s) {
    if (s == NULL) {
        return NULL;
    }
    size_t len = strlen(s);
    char *copy = (char *)malloc(len + 1U);
    if (copy == NULL) {
        return NULL;
    }
    memcpy(copy, s, len + 1U);
    return copy;
}

static bool cg_is_executable_file(const char *path) {
    struct stat st;
    if (path == NULL || path[0] == '\0') {
        return false;
    }
    if (stat(path, &st) != 0 || !S_ISREG(st.st_mode)) {
        return false;
    }
    return access(path, X_OK) == 0;
}

static char *cg_resolve_binary(const char *explicit_path) {
    if (explicit_path != NULL && explicit_path[0] != '\0') {
        return cg_strdup(explicit_path);
    }

    const char *env_bin = getenv("CRUCIBLE_GUEST_BIN");
    if (env_bin != NULL && env_bin[0] != '\0') {
        return cg_strdup(env_bin);
    }

    const char *path_env = getenv("PATH");
    if (path_env != NULL && path_env[0] != '\0') {
        const char *cursor = path_env;
        while (*cursor != '\0') {
            const char *sep = strchr(cursor, ':');
            size_t dir_len = sep != NULL ? (size_t)(sep - cursor) : strlen(cursor);
            if (dir_len > 0U) {
                const char *suffix = "/crucible-guest";
                size_t suffix_len = strlen(suffix);
                char *candidate = (char *)malloc(dir_len + suffix_len + 1U);
                if (candidate == NULL) {
                    return NULL;
                }
                memcpy(candidate, cursor, dir_len);
                memcpy(candidate + dir_len, suffix, suffix_len + 1U);
                if (cg_is_executable_file(candidate)) {
                    return candidate;
                }
                free(candidate);
            }
            if (sep == NULL) {
                break;
            }
            cursor = sep + 1;
        }
    }

    if (cg_is_executable_file("/bin/crucible-guest")) {
        return cg_strdup("/bin/crucible-guest");
    }
    if (cg_is_executable_file("/crucible-guest")) {
        return cg_strdup("/crucible-guest");
    }
    return NULL;
}

static bool cg_env_disables_crucible(void) {
    const char *val = getenv("CRUCIBLE_GUEST_DISABLE");
    if (val == NULL) {
        return false;
    }
    return strcmp(val, "1") == 0 || strcmp(val, "true") == 0 ||
           strcmp(val, "TRUE") == 0 || strcmp(val, "yes") == 0 ||
           strcmp(val, "YES") == 0;
}

static bool cg_validate_identifier(const char *value) {
    if (value == NULL) {
        return false;
    }
    size_t len = strlen(value);
    if (len == 0U || len > CG_MAX_IDENTIFIER_LEN) {
        return false;
    }
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)value[i];
        bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                  (c >= '0' && c <= '9') || c == '.' || c == '_' ||
                  c == '-' || c == '/' || c == ':';
        if (!ok) {
            return false;
        }
    }
    return true;
}

static bool cg_validate_u64_domain(uint64_t min, uint64_t max, uint64_t step, uint64_t def) {
    if (min > max || step == 0U || def < min || def > max) {
        return false;
    }
    return ((def - min) % step) == 0U;
}

static int cg_hex_nibble(char c) {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return 10 + (c - 'a');
    }
    if (c >= 'A' && c <= 'F') {
        return 10 + (c - 'A');
    }
    return -1;
}

static bool cg_normalize_hex64(const char *input, char out[CRUCIBLE_ALT_ID_BUF_LEN]) {
    if (input == NULL || strlen(input) != CRUCIBLE_ALT_ID_HEX_LEN) {
        return false;
    }
    for (size_t i = 0; i < CRUCIBLE_ALT_ID_HEX_LEN; ++i) {
        if (cg_hex_nibble(input[i]) < 0) {
            return false;
        }
        out[i] = (char)tolower((unsigned char)input[i]);
    }
    out[CRUCIBLE_ALT_ID_HEX_LEN] = '\0';
    return true;
}

static bool cg_parse_u64_exact(const char *text, uint64_t *out) {
    if (text == NULL || text[0] == '\0' || !isdigit((unsigned char)text[0])) {
        return false;
    }
    errno = 0;
    char *end = NULL;
    unsigned long long parsed = strtoull(text, &end, 10);
    if (errno != 0 || end == text || *end != '\0') {
        return false;
    }
    *out = (uint64_t)parsed;
    return true;
}

static void cg_free_scalar(cg_scalar_entry_t *entry) {
    free(entry->id);
    if (entry->alt_ids != NULL) {
        for (size_t i = 0; i < entry->alt_count; ++i) {
            free(entry->alt_ids[i]);
        }
        free(entry->alt_ids);
    }
}

static void cg_free_group(cg_group_entry_t *entry) {
    free(entry->id);
    free(entry->node);
    free(entry->adapter);
    if (entry->members != NULL) {
        for (size_t i = 0; i < entry->member_count; ++i) {
            free(entry->members[i].name);
            free(entry->members[i].cli_spec);
            if (entry->members[i].alt_ids != NULL) {
                for (size_t j = 0; j < entry->members[i].alt_count; ++j) {
                    free(entry->members[i].alt_ids[j]);
                }
                free(entry->members[i].alt_ids);
            }
        }
        free(entry->members);
    }
}

static cg_scalar_entry_t *cg_find_scalar(crucible_client_t *client, const char *id) {
    for (size_t i = 0; i < client->scalar_count; ++i) {
        if (strcmp(client->scalars[i].id, id) == 0) {
            return &client->scalars[i];
        }
    }
    return NULL;
}

static cg_group_entry_t *cg_find_group(crucible_client_t *client, const char *id) {
    for (size_t i = 0; i < client->group_count; ++i) {
        if (strcmp(client->groups[i].id, id) == 0) {
            return &client->groups[i];
        }
    }
    return NULL;
}

static crucible_status_t cg_exec_guest(
    crucible_client_t *client,
    char *const argv[],
    char *output,
    size_t output_cap,
    bool *out_fell_back) {
    *out_fell_back = false;
    if (output != NULL && output_cap > 0U) {
        output[0] = '\0';
    }

    if (client->fallback_active) {
        *out_fell_back = true;
        return CRUCIBLE_OK;
    }
    if (client->binary_path == NULL || client->binary_path[0] == '\0') {
        if (!client->strict) {
            client->fallback_active = true;
            *out_fell_back = true;
            return CRUCIBLE_OK;
        }
        return CRUCIBLE_ERR_TRANSPORT;
    }

    int out_pipe[2];
    if (pipe(out_pipe) != 0) {
        return CRUCIBLE_ERR_TRANSPORT;
    }

    pid_t child = fork();
    if (child < 0) {
        close(out_pipe[0]);
        close(out_pipe[1]);
        return CRUCIBLE_ERR_TRANSPORT;
    }

    if (child == 0) {
        close(out_pipe[0]);
        if (dup2(out_pipe[1], STDOUT_FILENO) < 0) {
            _exit(126);
        }
        if (out_pipe[1] != STDOUT_FILENO) {
            close(out_pipe[1]);
        }
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) {
            (void)dup2(devnull, STDERR_FILENO);
            if (devnull > STDERR_FILENO) {
                close(devnull);
            }
        }
        execv(client->binary_path, argv);
        _exit(127);
    }

    close(out_pipe[1]);
    size_t used = 0U;
    bool overflow = false;
    for (;;) {
        char scratch[256];
        ssize_t n = read(out_pipe[0], scratch, sizeof(scratch));
        if (n == 0) {
            break;
        }
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(out_pipe[0]);
            while (waitpid(child, NULL, 0) < 0 && errno == EINTR) {
            }
            return CRUCIBLE_ERR_TRANSPORT;
        }
        if (output != NULL && output_cap > 0U) {
            size_t avail = output_cap > used ? (output_cap - used - 1U) : 0U;
            size_t copy_len = (size_t)n < avail ? (size_t)n : avail;
            if (copy_len > 0U) {
                memcpy(output + used, scratch, copy_len);
                used += copy_len;
            }
            if (copy_len != (size_t)n) {
                overflow = true;
            }
        }
    }
    close(out_pipe[0]);

    int status = 0;
    pid_t waited = -1;
    do {
        waited = waitpid(child, &status, 0);
    } while (waited < 0 && errno == EINTR);

    if (waited != child || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        if (!client->strict) {
            client->fallback_active = true;
            *out_fell_back = true;
            return CRUCIBLE_OK;
        }
        return CRUCIBLE_ERR_TRANSPORT;
    }

    if (overflow) {
        return CRUCIBLE_ERR_INVALID_REPLY;
    }

    if (output != NULL && output_cap > 0U) {
        while (used > 0U && (output[used - 1U] == '\n' || output[used - 1U] == '\r')) {
            --used;
        }
        output[used] = '\0';
    }
    return CRUCIBLE_OK;
}

static crucible_status_t cg_read_urandom(uint8_t *out, size_t width) {
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) {
        return CRUCIBLE_ERR_TRANSPORT;
    }
    size_t got = 0U;
    while (got < width) {
        ssize_t n = read(fd, out + got, width - got);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            return CRUCIBLE_ERR_TRANSPORT;
        }
        if (n == 0) {
            close(fd);
            return CRUCIBLE_ERR_TRANSPORT;
        }
        got += (size_t)n;
    }
    close(fd);
    return CRUCIBLE_OK;
}

const char *crucible_strerror(crucible_status_t status) {
    switch (status) {
        case CRUCIBLE_OK:
            return "ok";
        case CRUCIBLE_ERR_INVALID_ARG:
            return "invalid argument";
        case CRUCIBLE_ERR_UNKNOWN_SELECTABLE:
            return "unknown selectable";
        case CRUCIBLE_ERR_DUPLICATE_SELECTABLE:
            return "duplicate selectable";
        case CRUCIBLE_ERR_KIND_MISMATCH:
            return "selectable kind mismatch";
        case CRUCIBLE_ERR_TRANSPORT:
            return "crucible-guest transport failed";
        case CRUCIBLE_ERR_INVALID_REPLY:
            return "invalid crucible-guest reply";
        case CRUCIBLE_ERR_ALLOC:
            return "memory allocation failed";
        default:
            return "unknown error";
    }
}

void crucible_client_options_init(crucible_client_options_t *opts) {
    if (opts != NULL) {
        crucible_client_options_t defaults = CRUCIBLE_CLIENT_OPTIONS_INIT;
        *opts = defaults;
    }
}

void crucible_u64_opts_init(crucible_u64_opts_t *opts) {
    if (opts != NULL) {
        crucible_u64_opts_t defaults = CRUCIBLE_U64_OPTS_INIT;
        *opts = defaults;
    }
}

void crucible_group_opts_init(crucible_group_opts_t *opts) {
    if (opts != NULL) {
        crucible_group_opts_t defaults = CRUCIBLE_GROUP_OPTS_INIT;
        *opts = defaults;
    }
}

crucible_client_t *crucible_client_create(const crucible_client_options_t *opts) {
    crucible_client_options_t cfg = CRUCIBLE_CLIENT_OPTIONS_INIT;
    if (opts != NULL) {
        cfg = *opts;
    }
    crucible_client_t *client = (crucible_client_t *)calloc(1U, sizeof(crucible_client_t));
    if (client == NULL) {
        return NULL;
    }
    client->strict = cfg.strict;
    if (!cfg.force_fallback) {
        client->binary_path = cg_resolve_binary(cfg.binary_path);
    }
    bool env_disabled = !cfg.ignore_disable_env && cg_env_disables_crucible();
    client->fallback_active =
        !cfg.strict && (cfg.force_fallback || env_disabled || client->binary_path == NULL);
    client->next_register_seq = 1U;
    client->next_request_seq = 1U;
    return client;
}

void crucible_client_destroy(crucible_client_t *client) {
    if (client == NULL) {
        return;
    }
    free(client->binary_path);
    for (size_t i = 0; i < client->scalar_count; ++i) {
        cg_free_scalar(&client->scalars[i]);
    }
    free(client->scalars);
    for (size_t i = 0; i < client->group_count; ++i) {
        cg_free_group(&client->groups[i]);
    }
    free(client->groups);
    free(client);
}

bool crucible_client_is_fallback_active(const crucible_client_t *client) {
    return client != NULL && client->fallback_active;
}

uint64_t crucible_client_next_register_sequence(const crucible_client_t *client) {
    return client != NULL ? client->next_register_seq : 0U;
}

uint64_t crucible_client_next_request_sequence(const crucible_client_t *client) {
    return client != NULL ? client->next_request_seq : 0U;
}

crucible_status_t crucible_setup_complete(crucible_client_t *client) {
    if (client == NULL) {
        return CRUCIBLE_ERR_INVALID_ARG;
    }
    char *argv[] = {client->binary_path, (char *)"setup-complete", NULL};
    bool fell_back = false;
    return cg_exec_guest(client, argv, NULL, 0U, &fell_back);
}

crucible_status_t crucible_test_done(crucible_client_t *client) {
    if (client == NULL) {
        return CRUCIBLE_ERR_INVALID_ARG;
    }
    char *argv[] = {client->binary_path, (char *)"test-done", NULL};
    bool fell_back = false;
    return cg_exec_guest(client, argv, NULL, 0U, &fell_back);
}

crucible_status_t crucible_event(
    crucible_client_t *client,
    const char *name,
    const crucible_kv_t *details,
    size_t detail_count) {
    if (client == NULL || name == NULL || name[0] == '\0') {
        return CRUCIBLE_ERR_INVALID_ARG;
    }
    if (detail_count > 0U && details == NULL) {
        return CRUCIBLE_ERR_INVALID_ARG;
    }

    char **argv = (char **)calloc(detail_count + 4U, sizeof(char *));
    char **pairs = detail_count > 0U ? (char **)calloc(detail_count, sizeof(char *)) : NULL;
    if (argv == NULL || (detail_count > 0U && pairs == NULL)) {
        free(argv);
        free(pairs);
        return CRUCIBLE_ERR_ALLOC;
    }

    argv[0] = client->binary_path;
    argv[1] = (char *)"event";
    argv[2] = (char *)name;

    crucible_status_t status = CRUCIBLE_OK;
    for (size_t i = 0; i < detail_count; ++i) {
        const char *key = details[i].key;
        const char *val = details[i].value != NULL ? details[i].value : "";
        if (key == NULL || key[0] == '\0' || strchr(key, '=') != NULL) {
            status = CRUCIBLE_ERR_INVALID_ARG;
            break;
        }
        size_t klen = strlen(key);
        size_t vlen = strlen(val);
        pairs[i] = (char *)malloc(klen + vlen + 2U);
        if (pairs[i] == NULL) {
            status = CRUCIBLE_ERR_ALLOC;
            break;
        }
        memcpy(pairs[i], key, klen);
        pairs[i][klen] = '=';
        memcpy(pairs[i] + klen + 1U, val, vlen + 1U);
        argv[3U + i] = pairs[i];
    }

    if (status == CRUCIBLE_OK) {
        bool fell_back = false;
        status = cg_exec_guest(client, argv, NULL, 0U, &fell_back);
    }

    if (pairs != NULL) {
        for (size_t i = 0; i < detail_count; ++i) {
            free(pairs[i]);
        }
        free(pairs);
    }
    free(argv);
    return status;
}

crucible_status_t crucible_coverage(crucible_client_t *client, const char *point) {
    if (client == NULL || point == NULL || point[0] == '\0') {
        return CRUCIBLE_ERR_INVALID_ARG;
    }
    char *argv[] = {client->binary_path, (char *)"coverage", (char *)point, NULL};
    bool fell_back = false;
    return cg_exec_guest(client, argv, NULL, 0U, &fell_back);
}

static crucible_status_t cg_emit_cond_assertion(
    crucible_client_t *client,
    const char *verb,
    const char *id,
    const char *message,
    bool condition) {
    if (client == NULL || id == NULL || id[0] == '\0' || message == NULL) {
        return CRUCIBLE_ERR_INVALID_ARG;
    }
    char *argv[] = {
        client->binary_path,
        (char *)verb,
        (char *)id,
        (char *)message,
        (char *)(condition ? "1" : "0"),
        NULL,
    };
    bool fell_back = false;
    return cg_exec_guest(client, argv, NULL, 0U, &fell_back);
}

crucible_status_t crucible_assert_always(
    crucible_client_t *client,
    const char *id,
    const char *message,
    bool condition) {
    return cg_emit_cond_assertion(client, "always", id, message, condition);
}

crucible_status_t crucible_assert_sometimes(
    crucible_client_t *client,
    const char *id,
    const char *message,
    bool condition) {
    return cg_emit_cond_assertion(client, "sometimes", id, message, condition);
}

crucible_status_t crucible_reachable(
    crucible_client_t *client,
    const char *id,
    const char *message) {
    if (client == NULL || id == NULL || id[0] == '\0' || message == NULL) {
        return CRUCIBLE_ERR_INVALID_ARG;
    }
    char *argv[] = {
        client->binary_path, (char *)"reachable", (char *)id, (char *)message, NULL,
    };
    bool fell_back = false;
    return cg_exec_guest(client, argv, NULL, 0U, &fell_back);
}

crucible_status_t crucible_unreachable(
    crucible_client_t *client,
    const char *id,
    const char *message) {
    if (client == NULL || id == NULL || id[0] == '\0' || message == NULL) {
        return CRUCIBLE_ERR_INVALID_ARG;
    }
    char *argv[] = {
        client->binary_path, (char *)"unreachable", (char *)id, (char *)message, NULL,
    };
    bool fell_back = false;
    return cg_exec_guest(client, argv, NULL, 0U, &fell_back);
}

static crucible_status_t cg_reserve_scalar(crucible_client_t *client) {
    if (client->scalar_count < client->scalar_cap) {
        return CRUCIBLE_OK;
    }
    size_t next_cap = client->scalar_cap == 0U ? 8U : client->scalar_cap * 2U;
    cg_scalar_entry_t *grown =
        (cg_scalar_entry_t *)realloc(client->scalars, next_cap * sizeof(cg_scalar_entry_t));
    if (grown == NULL) {
        return CRUCIBLE_ERR_ALLOC;
    }
    client->scalars = grown;
    client->scalar_cap = next_cap;
    return CRUCIBLE_OK;
}

static crucible_status_t cg_reserve_group(crucible_client_t *client) {
    if (client->group_count < client->group_cap) {
        return CRUCIBLE_OK;
    }
    size_t next_cap = client->group_cap == 0U ? 4U : client->group_cap * 2U;
    cg_group_entry_t *grown =
        (cg_group_entry_t *)realloc(client->groups, next_cap * sizeof(cg_group_entry_t));
    if (grown == NULL) {
        return CRUCIBLE_ERR_ALLOC;
    }
    client->groups = grown;
    client->group_cap = next_cap;
    return CRUCIBLE_OK;
}

crucible_status_t crucible_register_bool(
    crucible_client_t *client,
    const char *id,
    const crucible_bool_opts_t *opts) {
    crucible_bool_opts_t cfg = CRUCIBLE_BOOL_OPTS_INIT;
    if (opts != NULL) {
        cfg = *opts;
    }
    if (client == NULL || !cg_validate_identifier(id)) {
        return CRUCIBLE_ERR_INVALID_ARG;
    }
    if (cg_find_scalar(client, id) != NULL || cg_find_group(client, id) != NULL) {
        return CRUCIBLE_ERR_DUPLICATE_SELECTABLE;
    }

    char seq_buf[32];
    (void)snprintf(seq_buf, sizeof(seq_buf), "%" PRIu64, client->next_register_seq);
    char *argv[] = {
        client->binary_path,
        (char *)"selectable",
        (char *)"register-bool",
        seq_buf,
        (char *)id,
        (char *)(cfg.default_value ? "true" : "false"),
        NULL,
    };

    crucible_status_t status = cg_reserve_scalar(client);
    if (status != CRUCIBLE_OK) {
        return status;
    }
    char *id_copy = cg_strdup(id);
    if (id_copy == NULL) {
        return CRUCIBLE_ERR_ALLOC;
    }

    bool fell_back = false;
    status = cg_exec_guest(client, argv, NULL, 0U, &fell_back);
    if (status != CRUCIBLE_OK) {
        free(id_copy);
        return status;
    }

    cg_scalar_entry_t *entry = &client->scalars[client->scalar_count++];
    memset(entry, 0, sizeof(*entry));
    entry->id = id_copy;
    entry->kind = CRUCIBLE_VALUE_BOOL;
    entry->default_bool = cfg.default_value;
    client->next_register_seq += 1U;
    return CRUCIBLE_OK;
}

crucible_status_t crucible_choose_bool(
    crucible_client_t *client,
    const char *id,
    const char *instance,
    bool *out_value) {
    if (client == NULL || out_value == NULL || !cg_validate_identifier(id) ||
        !cg_validate_identifier(instance)) {
        return CRUCIBLE_ERR_INVALID_ARG;
    }
    cg_scalar_entry_t *reg = cg_find_scalar(client, id);
    if (reg == NULL) {
        return cg_find_group(client, id) != NULL ? CRUCIBLE_ERR_KIND_MISMATCH
                                                 : CRUCIBLE_ERR_UNKNOWN_SELECTABLE;
    }
    if (reg->kind != CRUCIBLE_VALUE_BOOL) {
        return CRUCIBLE_ERR_KIND_MISMATCH;
    }

    char seq_buf[32];
    (void)snprintf(seq_buf, sizeof(seq_buf), "%" PRIu64, client->next_request_seq);
    client->next_request_seq += 1U;

    char *argv[] = {
        client->binary_path,
        (char *)"selectable",
        (char *)"choose-bool",
        seq_buf,
        (char *)id,
        (char *)instance,
        NULL,
    };
    char output[64];
    bool fell_back = false;
    crucible_status_t status = cg_exec_guest(client, argv, output, sizeof(output), &fell_back);
    if (status != CRUCIBLE_OK) {
        return status;
    }
    if (fell_back) {
        *out_value = reg->default_bool;
        return CRUCIBLE_OK;
    }
    if (strcmp(output, "boolean=true") == 0) {
        *out_value = true;
        return CRUCIBLE_OK;
    }
    if (strcmp(output, "boolean=false") == 0) {
        *out_value = false;
        return CRUCIBLE_OK;
    }
    return CRUCIBLE_ERR_INVALID_REPLY;
}

crucible_status_t crucible_register_u64(
    crucible_client_t *client,
    const char *id,
    const crucible_u64_opts_t *opts) {
    if (client == NULL || opts == NULL || !cg_validate_identifier(id)) {
        return CRUCIBLE_ERR_INVALID_ARG;
    }
    uint64_t step = opts->step == 0U ? 1U : opts->step;
    if (!cg_validate_u64_domain(opts->min, opts->max, step, opts->default_value)) {
        return CRUCIBLE_ERR_INVALID_ARG;
    }
    if (cg_find_scalar(client, id) != NULL || cg_find_group(client, id) != NULL) {
        return CRUCIBLE_ERR_DUPLICATE_SELECTABLE;
    }

    char seq_buf[32], min_buf[32], max_buf[32], step_buf[32], def_buf[32];
    (void)snprintf(seq_buf, sizeof(seq_buf), "%" PRIu64, client->next_register_seq);
    (void)snprintf(min_buf, sizeof(min_buf), "%" PRIu64, opts->min);
    (void)snprintf(max_buf, sizeof(max_buf), "%" PRIu64, opts->max);
    (void)snprintf(step_buf, sizeof(step_buf), "%" PRIu64, step);
    (void)snprintf(def_buf, sizeof(def_buf), "%" PRIu64, opts->default_value);
    const char *unit_arg = (opts->unit != NULL && opts->unit[0] != '\0') ? opts->unit : "-";

    char *argv[] = {
        client->binary_path,
        (char *)"selectable",
        (char *)"register-u64",
        seq_buf,
        (char *)id,
        min_buf,
        max_buf,
        step_buf,
        def_buf,
        (char *)unit_arg,
        NULL,
    };

    crucible_status_t status = cg_reserve_scalar(client);
    if (status != CRUCIBLE_OK) {
        return status;
    }
    char *id_copy = cg_strdup(id);
    if (id_copy == NULL) {
        return CRUCIBLE_ERR_ALLOC;
    }

    bool fell_back = false;
    status = cg_exec_guest(client, argv, NULL, 0U, &fell_back);
    if (status != CRUCIBLE_OK) {
        free(id_copy);
        return status;
    }

    cg_scalar_entry_t *entry = &client->scalars[client->scalar_count++];
    memset(entry, 0, sizeof(*entry));
    entry->id = id_copy;
    entry->kind = CRUCIBLE_VALUE_U64;
    entry->min = opts->min;
    entry->max = opts->max;
    entry->step = step;
    entry->default_u64 = opts->default_value;
    client->next_register_seq += 1U;
    return CRUCIBLE_OK;
}

crucible_status_t crucible_choose_u64(
    crucible_client_t *client,
    const char *id,
    const char *instance,
    uint64_t *out_value) {
    if (client == NULL || out_value == NULL || !cg_validate_identifier(id) ||
        !cg_validate_identifier(instance)) {
        return CRUCIBLE_ERR_INVALID_ARG;
    }
    cg_scalar_entry_t *reg = cg_find_scalar(client, id);
    if (reg == NULL) {
        return cg_find_group(client, id) != NULL ? CRUCIBLE_ERR_KIND_MISMATCH
                                                 : CRUCIBLE_ERR_UNKNOWN_SELECTABLE;
    }
    if (reg->kind != CRUCIBLE_VALUE_U64) {
        return CRUCIBLE_ERR_KIND_MISMATCH;
    }

    char seq_buf[32], min_buf[32], max_buf[32], step_buf[32];
    (void)snprintf(seq_buf, sizeof(seq_buf), "%" PRIu64, client->next_request_seq);
    (void)snprintf(min_buf, sizeof(min_buf), "%" PRIu64, reg->min);
    (void)snprintf(max_buf, sizeof(max_buf), "%" PRIu64, reg->max);
    (void)snprintf(step_buf, sizeof(step_buf), "%" PRIu64, reg->step);
    client->next_request_seq += 1U;

    char *argv[] = {
        client->binary_path,
        (char *)"selectable",
        (char *)"choose-u64",
        seq_buf,
        (char *)id,
        (char *)instance,
        min_buf,
        max_buf,
        step_buf,
        NULL,
    };
    char output[64];
    bool fell_back = false;
    crucible_status_t status = cg_exec_guest(client, argv, output, sizeof(output), &fell_back);
    if (status != CRUCIBLE_OK) {
        return status;
    }
    if (fell_back) {
        *out_value = reg->default_u64;
        return CRUCIBLE_OK;
    }
    if (strncmp(output, "u64=", 4U) != 0) {
        return CRUCIBLE_ERR_INVALID_REPLY;
    }
    uint64_t parsed = 0U;
    if (!cg_parse_u64_exact(output + 4, &parsed)) {
        return CRUCIBLE_ERR_INVALID_REPLY;
    }
    if (parsed < reg->min || parsed > reg->max || ((parsed - reg->min) % reg->step) != 0U) {
        return CRUCIBLE_ERR_INVALID_REPLY;
    }
    *out_value = parsed;
    return CRUCIBLE_OK;
}

crucible_status_t crucible_register_discrete(
    crucible_client_t *client,
    const char *id,
    const crucible_discrete_opts_t *opts) {
    char norm_default[CRUCIBLE_ALT_ID_BUF_LEN];
    if (client == NULL || opts == NULL || !cg_validate_identifier(id) ||
        !cg_normalize_hex64(opts->default_id, norm_default) ||
        opts->alternatives == NULL || opts->alternative_count == 0U) {
        return CRUCIBLE_ERR_INVALID_ARG;
    }
    if (cg_find_scalar(client, id) != NULL || cg_find_group(client, id) != NULL) {
        return CRUCIBLE_ERR_DUPLICATE_SELECTABLE;
    }

    size_t count = opts->alternative_count;
    char **alt_ids = (char **)calloc(count, sizeof(char *));
    char **alt_args = (char **)calloc(count, sizeof(char *));
    char **argv = (char **)calloc(count + 7U, sizeof(char *));
    if (alt_ids == NULL || alt_args == NULL || argv == NULL) {
        free(alt_ids);
        free(alt_args);
        free(argv);
        return CRUCIBLE_ERR_ALLOC;
    }

    bool found_default = false;
    crucible_status_t status = CRUCIBLE_OK;
    for (size_t i = 0; i < count; ++i) {
        char norm_id[CRUCIBLE_ALT_ID_BUF_LEN];
        const char *label = opts->alternatives[i].label;
        if (!cg_normalize_hex64(opts->alternatives[i].id, norm_id) ||
            label == NULL || label[0] == '\0') {
            status = CRUCIBLE_ERR_INVALID_ARG;
            break;
        }
        for (size_t j = 0; j < i; ++j) {
            if (strcmp(alt_ids[j], norm_id) == 0) {
                status = CRUCIBLE_ERR_INVALID_ARG;
                break;
            }
        }
        if (status != CRUCIBLE_OK) {
            break;
        }
        if (strcmp(norm_id, norm_default) == 0) {
            found_default = true;
        }
        alt_ids[i] = cg_strdup(norm_id);
        size_t lbl_len = strlen(label);
        alt_args[i] = (char *)malloc(CRUCIBLE_ALT_ID_HEX_LEN + lbl_len + 2U);
        if (alt_ids[i] == NULL || alt_args[i] == NULL) {
            status = CRUCIBLE_ERR_ALLOC;
            break;
        }
        memcpy(alt_args[i], norm_id, CRUCIBLE_ALT_ID_HEX_LEN);
        alt_args[i][CRUCIBLE_ALT_ID_HEX_LEN] = '=';
        memcpy(alt_args[i] + CRUCIBLE_ALT_ID_HEX_LEN + 1U, label, lbl_len + 1U);
    }

    if (status == CRUCIBLE_OK && !found_default) {
        status = CRUCIBLE_ERR_INVALID_ARG;
    }

    char *id_copy = NULL;
    if (status == CRUCIBLE_OK) {
        status = cg_reserve_scalar(client);
    }
    if (status == CRUCIBLE_OK) {
        id_copy = cg_strdup(id);
        if (id_copy == NULL) {
            status = CRUCIBLE_ERR_ALLOC;
        }
    }

    if (status == CRUCIBLE_OK) {
        char seq_buf[32];
        (void)snprintf(seq_buf, sizeof(seq_buf), "%" PRIu64, client->next_register_seq);
        argv[0] = client->binary_path;
        argv[1] = (char *)"selectable";
        argv[2] = (char *)"register-discrete";
        argv[3] = seq_buf;
        argv[4] = (char *)id;
        argv[5] = norm_default;
        for (size_t i = 0; i < count; ++i) {
            argv[6U + i] = alt_args[i];
        }
        bool fell_back = false;
        status = cg_exec_guest(client, argv, NULL, 0U, &fell_back);
    }

    for (size_t i = 0; i < count; ++i) {
        free(alt_args[i]);
    }
    free(alt_args);
    free(argv);

    if (status != CRUCIBLE_OK) {
        free(id_copy);
        for (size_t i = 0; i < count; ++i) {
            free(alt_ids[i]);
        }
        free(alt_ids);
        return status;
    }

    cg_scalar_entry_t *entry = &client->scalars[client->scalar_count++];
    memset(entry, 0, sizeof(*entry));
    entry->id = id_copy;
    entry->kind = CRUCIBLE_VALUE_DISCRETE;
    memcpy(entry->default_disc, norm_default, CRUCIBLE_ALT_ID_BUF_LEN);
    entry->alt_ids = alt_ids;
    entry->alt_count = count;
    client->next_register_seq += 1U;
    return CRUCIBLE_OK;
}

crucible_status_t crucible_choose_discrete(
    crucible_client_t *client,
    const char *id,
    const char *instance,
    char out_id[CRUCIBLE_ALT_ID_BUF_LEN]) {
    if (client == NULL || out_id == NULL || !cg_validate_identifier(id) ||
        !cg_validate_identifier(instance)) {
        return CRUCIBLE_ERR_INVALID_ARG;
    }
    cg_scalar_entry_t *reg = cg_find_scalar(client, id);
    if (reg == NULL) {
        return cg_find_group(client, id) != NULL ? CRUCIBLE_ERR_KIND_MISMATCH
                                                 : CRUCIBLE_ERR_UNKNOWN_SELECTABLE;
    }
    if (reg->kind != CRUCIBLE_VALUE_DISCRETE) {
        return CRUCIBLE_ERR_KIND_MISMATCH;
    }

    char **argv = (char **)calloc(reg->alt_count + 7U, sizeof(char *));
    if (argv == NULL) {
        return CRUCIBLE_ERR_ALLOC;
    }
    char seq_buf[32];
    (void)snprintf(seq_buf, sizeof(seq_buf), "%" PRIu64, client->next_request_seq);
    client->next_request_seq += 1U;

    argv[0] = client->binary_path;
    argv[1] = (char *)"selectable";
    argv[2] = (char *)"choose-discrete";
    argv[3] = seq_buf;
    argv[4] = (char *)id;
    argv[5] = (char *)instance;
    for (size_t i = 0; i < reg->alt_count; ++i) {
        argv[6U + i] = reg->alt_ids[i];
    }

    char output[128];
    bool fell_back = false;
    crucible_status_t status = cg_exec_guest(client, argv, output, sizeof(output), &fell_back);
    free(argv);
    if (status != CRUCIBLE_OK) {
        return status;
    }
    if (fell_back) {
        memcpy(out_id, reg->default_disc, CRUCIBLE_ALT_ID_BUF_LEN);
        return CRUCIBLE_OK;
    }
    if (strncmp(output, "discrete=", 9U) != 0) {
        return CRUCIBLE_ERR_INVALID_REPLY;
    }
    char norm_chosen[CRUCIBLE_ALT_ID_BUF_LEN];
    if (!cg_normalize_hex64(output + 9, norm_chosen)) {
        return CRUCIBLE_ERR_INVALID_REPLY;
    }
    for (size_t i = 0; i < reg->alt_count; ++i) {
        if (strcmp(reg->alt_ids[i], norm_chosen) == 0) {
            memcpy(out_id, norm_chosen, CRUCIBLE_ALT_ID_BUF_LEN);
            return CRUCIBLE_OK;
        }
    }
    return CRUCIBLE_ERR_INVALID_REPLY;
}

static crucible_status_t cg_build_group_member(
    const crucible_group_member_t *src,
    cg_group_member_stored_t *dst) {
    memset(dst, 0, sizeof(*dst));
    if (src == NULL || !cg_validate_identifier(src->name)) {
        return CRUCIBLE_ERR_INVALID_ARG;
    }
    dst->name = cg_strdup(src->name);
    if (dst->name == NULL) {
        return CRUCIBLE_ERR_ALLOC;
    }
    dst->kind = src->kind;

    if (src->kind == CRUCIBLE_VALUE_BOOL) {
        dst->default_bool = src->spec.boolean.default_value;
        const char *val_str = dst->default_bool ? "true" : "false";
        size_t need = strlen("bool@") + strlen(src->name) + 1U + strlen(val_str) + 1U;
        dst->cli_spec = (char *)malloc(need);
        if (dst->cli_spec == NULL) {
            return CRUCIBLE_ERR_ALLOC;
        }
        (void)snprintf(dst->cli_spec, need, "bool@%s@%s", src->name, val_str);
        return CRUCIBLE_OK;
    }

    if (src->kind == CRUCIBLE_VALUE_U64) {
        uint64_t mn = src->spec.u64.min;
        uint64_t mx = src->spec.u64.max;
        uint64_t st = src->spec.u64.step == 0U ? 1U : src->spec.u64.step;
        uint64_t df = src->spec.u64.default_value;
        const char *unit =
            (src->spec.u64.unit != NULL && src->spec.u64.unit[0] != '\0')
                ? src->spec.u64.unit
                : "-";
        if (!cg_validate_u64_domain(mn, mx, st, df) || strchr(unit, '@') != NULL) {
            return CRUCIBLE_ERR_INVALID_ARG;
        }
        dst->min = mn;
        dst->max = mx;
        dst->step = st;
        dst->default_u64 = df;
        size_t need = strlen(src->name) + strlen(unit) + 128U;
        dst->cli_spec = (char *)malloc(need);
        if (dst->cli_spec == NULL) {
            return CRUCIBLE_ERR_ALLOC;
        }
        (void)snprintf(
            dst->cli_spec,
            need,
            "u64@%s@%" PRIu64 "@%" PRIu64 "@%" PRIu64 "@%" PRIu64 "@%s",
            src->name,
            mn,
            mx,
            st,
            df,
            unit);
        return CRUCIBLE_OK;
    }

    if (src->kind == CRUCIBLE_VALUE_DISCRETE) {
        size_t count = src->spec.discrete.alternative_count;
        const crucible_discrete_alt_t *alts = src->spec.discrete.alternatives;
        if (alts == NULL || count == 0U ||
            !cg_normalize_hex64(src->spec.discrete.default_id, dst->default_disc)) {
            return CRUCIBLE_ERR_INVALID_ARG;
        }
        dst->alt_ids = (char **)calloc(count, sizeof(char *));
        if (dst->alt_ids == NULL) {
            return CRUCIBLE_ERR_ALLOC;
        }
        dst->alt_count = count;

        bool found_default = false;
        size_t total_len =
            strlen("discrete@") + strlen(src->name) + 1U + CRUCIBLE_ALT_ID_HEX_LEN + 1U;
        for (size_t i = 0; i < count; ++i) {
            char norm_id[CRUCIBLE_ALT_ID_BUF_LEN];
            const char *label = alts[i].label;
            if (!cg_normalize_hex64(alts[i].id, norm_id) || label == NULL ||
                label[0] == '\0' || strchr(label, '@') != NULL ||
                strchr(label, ',') != NULL || strchr(label, '=') != NULL) {
                return CRUCIBLE_ERR_INVALID_ARG;
            }
            for (size_t j = 0; j < i; ++j) {
                if (strcmp(dst->alt_ids[j], norm_id) == 0) {
                    return CRUCIBLE_ERR_INVALID_ARG;
                }
            }
            if (strcmp(norm_id, dst->default_disc) == 0) {
                found_default = true;
            }
            dst->alt_ids[i] = cg_strdup(norm_id);
            if (dst->alt_ids[i] == NULL) {
                return CRUCIBLE_ERR_ALLOC;
            }
            total_len += CRUCIBLE_ALT_ID_HEX_LEN + 1U + strlen(label) + 1U;
        }
        if (!found_default) {
            return CRUCIBLE_ERR_INVALID_ARG;
        }

        dst->cli_spec = (char *)malloc(total_len + 1U);
        if (dst->cli_spec == NULL) {
            return CRUCIBLE_ERR_ALLOC;
        }
        int written = snprintf(
            dst->cli_spec, total_len + 1U, "discrete@%s@%s@", src->name, dst->default_disc);
        size_t pos = written > 0 ? (size_t)written : 0U;
        for (size_t i = 0; i < count; ++i) {
            if (i > 0U) {
                dst->cli_spec[pos++] = ',';
            }
            size_t lbl_len = strlen(alts[i].label);
            memcpy(dst->cli_spec + pos, dst->alt_ids[i], CRUCIBLE_ALT_ID_HEX_LEN);
            pos += CRUCIBLE_ALT_ID_HEX_LEN;
            dst->cli_spec[pos++] = '=';
            memcpy(dst->cli_spec + pos, alts[i].label, lbl_len);
            pos += lbl_len;
        }
        dst->cli_spec[pos] = '\0';
        return CRUCIBLE_OK;
    }

    return CRUCIBLE_ERR_INVALID_ARG;
}

crucible_status_t crucible_register_group(
    crucible_client_t *client,
    const char *id,
    const crucible_group_opts_t *opts) {
    if (client == NULL || opts == NULL || !cg_validate_identifier(id) ||
        !cg_validate_identifier(opts->node) || !cg_validate_identifier(opts->adapter) ||
        opts->members == NULL || opts->member_count == 0U) {
        return CRUCIBLE_ERR_INVALID_ARG;
    }
    if (cg_find_scalar(client, id) != NULL || cg_find_group(client, id) != NULL) {
        return CRUCIBLE_ERR_DUPLICATE_SELECTABLE;
    }

    uint32_t version = opts->version == 0U ? 1U : opts->version;
    cg_group_entry_t temp;
    memset(&temp, 0, sizeof(temp));
    temp.id = cg_strdup(id);
    temp.node = cg_strdup(opts->node);
    temp.adapter = cg_strdup(opts->adapter);
    temp.version = version;
    temp.members = (cg_group_member_stored_t *)calloc(
        opts->member_count, sizeof(cg_group_member_stored_t));
    temp.member_count = opts->member_count;
    if (temp.id == NULL || temp.node == NULL || temp.adapter == NULL || temp.members == NULL) {
        cg_free_group(&temp);
        return CRUCIBLE_ERR_ALLOC;
    }

    for (size_t i = 0; i < opts->member_count; ++i) {
        crucible_status_t st = cg_build_group_member(&opts->members[i], &temp.members[i]);
        if (st != CRUCIBLE_OK) {
            cg_free_group(&temp);
            return st;
        }
        for (size_t j = 0; j < i; ++j) {
            if (strcmp(temp.members[j].name, temp.members[i].name) == 0) {
                cg_free_group(&temp);
                return CRUCIBLE_ERR_INVALID_ARG;
            }
        }
    }

    crucible_status_t status = cg_reserve_group(client);
    if (status != CRUCIBLE_OK) {
        cg_free_group(&temp);
        return status;
    }

    char **argv = (char **)calloc(opts->member_count + 9U, sizeof(char *));
    if (argv == NULL) {
        cg_free_group(&temp);
        return CRUCIBLE_ERR_ALLOC;
    }
    char seq_buf[32], ver_buf[16];
    (void)snprintf(seq_buf, sizeof(seq_buf), "%" PRIu64, client->next_register_seq);
    (void)snprintf(ver_buf, sizeof(ver_buf), "%" PRIu32, version);

    argv[0] = client->binary_path;
    argv[1] = (char *)"selectable";
    argv[2] = (char *)"register-group";
    argv[3] = seq_buf;
    argv[4] = temp.id;
    argv[5] = temp.node;
    argv[6] = temp.adapter;
    argv[7] = ver_buf;
    for (size_t i = 0; i < opts->member_count; ++i) {
        argv[8U + i] = temp.members[i].cli_spec;
    }

    bool fell_back = false;
    status = cg_exec_guest(client, argv, NULL, 0U, &fell_back);
    free(argv);
    if (status != CRUCIBLE_OK) {
        cg_free_group(&temp);
        return status;
    }

    client->groups[client->group_count++] = temp;
    client->next_register_seq += 1U;
    return CRUCIBLE_OK;
}

crucible_status_t crucible_choose_group(
    crucible_client_t *client,
    const char *id,
    const char *instance,
    crucible_group_value_t *out_values,
    size_t value_count) {
    if (client == NULL || out_values == NULL || !cg_validate_identifier(id) ||
        !cg_validate_identifier(instance)) {
        return CRUCIBLE_ERR_INVALID_ARG;
    }
    cg_group_entry_t *reg = cg_find_group(client, id);
    if (reg == NULL) {
        return cg_find_scalar(client, id) != NULL ? CRUCIBLE_ERR_KIND_MISMATCH
                                                  : CRUCIBLE_ERR_UNKNOWN_SELECTABLE;
    }
    if (value_count != reg->member_count) {
        return CRUCIBLE_ERR_INVALID_ARG;
    }

    char **argv = (char **)calloc(reg->member_count + 10U, sizeof(char *));
    char *output = (char *)malloc(CG_OUTPUT_CAPACITY);
    bool *seen = (bool *)calloc(reg->member_count, sizeof(bool));
    if (argv == NULL || output == NULL || seen == NULL) {
        free(argv);
        free(output);
        free(seen);
        return CRUCIBLE_ERR_ALLOC;
    }

    char seq_buf[32], ver_buf[16];
    (void)snprintf(seq_buf, sizeof(seq_buf), "%" PRIu64, client->next_request_seq);
    (void)snprintf(ver_buf, sizeof(ver_buf), "%" PRIu32, reg->version);
    client->next_request_seq += 1U;

    argv[0] = client->binary_path;
    argv[1] = (char *)"selectable";
    argv[2] = (char *)"choose-group";
    argv[3] = seq_buf;
    argv[4] = reg->id;
    argv[5] = (char *)instance;
    argv[6] = reg->node;
    argv[7] = reg->adapter;
    argv[8] = ver_buf;
    for (size_t i = 0; i < reg->member_count; ++i) {
        argv[9U + i] = reg->members[i].cli_spec;
    }

    bool fell_back = false;
    crucible_status_t status = cg_exec_guest(client, argv, output, CG_OUTPUT_CAPACITY, &fell_back);
    free(argv);
    if (status != CRUCIBLE_OK) {
        free(output);
        free(seen);
        return status;
    }

    if (fell_back) {
        for (size_t i = 0; i < reg->member_count; ++i) {
            memset(&out_values[i], 0, sizeof(out_values[i]));
            out_values[i].kind = reg->members[i].kind;
            out_values[i].bool_val = reg->members[i].default_bool;
            out_values[i].u64_val = reg->members[i].default_u64;
            memcpy(
                out_values[i].discrete_id,
                reg->members[i].default_disc,
                CRUCIBLE_ALT_ID_BUF_LEN);
        }
        free(output);
        free(seen);
        return CRUCIBLE_OK;
    }

    char *cursor = output;
    size_t parsed_count = 0U;
    while (*cursor != '\0') {
        char *newline = strchr(cursor, '\n');
        if (newline != NULL) {
            *newline = '\0';
        }
        if (*cursor != '\0') {
            char *eq = strchr(cursor, '=');
            if (eq == NULL) {
                status = CRUCIBLE_ERR_INVALID_REPLY;
                break;
            }
            *eq = '\0';
            const char *name = cursor;
            const char *typed_val = eq + 1;

            size_t idx = reg->member_count;
            for (size_t i = 0; i < reg->member_count; ++i) {
                if (strcmp(reg->members[i].name, name) == 0) {
                    idx = i;
                    break;
                }
            }
            if (idx == reg->member_count || seen[idx]) {
                status = CRUCIBLE_ERR_INVALID_REPLY;
                break;
            }

            cg_group_member_stored_t *m = &reg->members[idx];
            memset(&out_values[idx], 0, sizeof(out_values[idx]));
            out_values[idx].kind = m->kind;

            if (m->kind == CRUCIBLE_VALUE_BOOL) {
                if (strcmp(typed_val, "boolean:true") == 0) {
                    out_values[idx].bool_val = true;
                } else if (strcmp(typed_val, "boolean:false") == 0) {
                    out_values[idx].bool_val = false;
                } else {
                    status = CRUCIBLE_ERR_INVALID_REPLY;
                    break;
                }
            } else if (m->kind == CRUCIBLE_VALUE_U64) {
                uint64_t val = 0U;
                if (strncmp(typed_val, "u64:", 4U) != 0 ||
                    !cg_parse_u64_exact(typed_val + 4, &val) || val < m->min ||
                    val > m->max || ((val - m->min) % m->step) != 0U) {
                    status = CRUCIBLE_ERR_INVALID_REPLY;
                    break;
                }
                out_values[idx].u64_val = val;
            } else {
                char norm[CRUCIBLE_ALT_ID_BUF_LEN];
                if (strncmp(typed_val, "discrete:", 9U) != 0 ||
                    !cg_normalize_hex64(typed_val + 9, norm)) {
                    status = CRUCIBLE_ERR_INVALID_REPLY;
                    break;
                }
                bool ok = false;
                for (size_t j = 0; j < m->alt_count; ++j) {
                    if (strcmp(m->alt_ids[j], norm) == 0) {
                        ok = true;
                        break;
                    }
                }
                if (!ok) {
                    status = CRUCIBLE_ERR_INVALID_REPLY;
                    break;
                }
                memcpy(out_values[idx].discrete_id, norm, CRUCIBLE_ALT_ID_BUF_LEN);
            }
            seen[idx] = true;
            parsed_count += 1U;
        }
        if (newline == NULL) {
            break;
        }
        cursor = newline + 1;
    }

    if (status == CRUCIBLE_OK && parsed_count != reg->member_count) {
        status = CRUCIBLE_ERR_INVALID_REPLY;
    }

    free(output);
    free(seen);
    return status;
}

crucible_status_t crucible_random_bytes(
    crucible_client_t *client,
    uint8_t *out_bytes,
    size_t width,
    const char *stream_tag) {
    if (client == NULL || out_bytes == NULL || width == 0U ||
        width > CRUCIBLE_MAX_RANDOM_WIDTH) {
        return CRUCIBLE_ERR_INVALID_ARG;
    }
    const char *tag = (stream_tag != NULL && stream_tag[0] != '\0')
                          ? stream_tag
                          : CRUCIBLE_DEFAULT_RANDOM_STREAM_TAG;
    char width_buf[4];
    (void)snprintf(width_buf, sizeof(width_buf), "%zu", width);
    char *argv[] = {
        client->binary_path,
        (char *)"get-random",
        width_buf,
        (char *)tag,
        NULL,
    };

    char output[64];
    bool fell_back = false;
    crucible_status_t status = cg_exec_guest(client, argv, output, sizeof(output), &fell_back);
    if (status != CRUCIBLE_OK) {
        return status;
    }
    if (fell_back) {
        return cg_read_urandom(out_bytes, width);
    }
    if (strlen(output) != width * 2U) {
        return CRUCIBLE_ERR_INVALID_REPLY;
    }
    for (size_t i = 0; i < width; ++i) {
        int hi = cg_hex_nibble(output[2U * i]);
        int lo = cg_hex_nibble(output[2U * i + 1U]);
        if (hi < 0 || lo < 0) {
            return CRUCIBLE_ERR_INVALID_REPLY;
        }
        out_bytes[i] = (uint8_t)((hi << 4) | lo);
    }
    return CRUCIBLE_OK;
}

crucible_status_t crucible_random_u64(
    crucible_client_t *client,
    const char *stream_tag,
    uint64_t *out_value) {
    if (out_value == NULL) {
        return CRUCIBLE_ERR_INVALID_ARG;
    }
    uint8_t raw[8];
    crucible_status_t status = crucible_random_bytes(client, raw, 8U, stream_tag);
    if (status != CRUCIBLE_OK) {
        return status;
    }
    uint64_t val = 0U;
    for (size_t i = 0; i < 8U; ++i) {
        val |= ((uint64_t)raw[i]) << (8U * i);
    }
    *out_value = val;
    return CRUCIBLE_OK;
}
