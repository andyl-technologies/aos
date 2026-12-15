#define _POSIX_C_SOURCE 200809L

#include "crucible_guest.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static const char FAST_ID[] =
    "0101010101010101010101010101010101010101010101010101010101010101";
static const char SAFE_ID[] =
    "0202020202020202020202020202020202020202020202020202020202020202";

static int run_mock_guest(int argc, char **argv) {
    const char *log_path = getenv("CRUCIBLE_C_MOCK_LOG");
    if (log_path != NULL && log_path[0] != '\0') {
        FILE *fp = fopen(log_path, "a");
        if (fp != NULL) {
            for (int i = 1; i < argc; ++i) {
                if (i > 1) {
                    fputc('|', fp);
                }
                fputs(argv[i], fp);
            }
            fputc('\n', fp);
            fclose(fp);
        }
    }

    const char *mode = getenv("CRUCIBLE_C_MOCK_MODE");
    if (mode != NULL && strcmp(mode, "fail") == 0) {
        fputs("doorbell unavailable\n", stderr);
        return 1;
    }
    if (mode != NULL && strcmp(mode, "bad-reply") == 0) {
        puts("u64=999");
        return 0;
    }

    if (argc >= 3 && strcmp(argv[1], "selectable") == 0) {
        if (strcmp(argv[2], "choose-bool") == 0) {
            puts("boolean=true");
        } else if (strcmp(argv[2], "choose-u64") == 0) {
            puts("u64=7");
        } else if (strcmp(argv[2], "choose-discrete") == 0) {
            printf("discrete=%s\n", FAST_ID);
        } else if (strcmp(argv[2], "choose-group") == 0) {
            puts("recovery.fast=boolean:false");
            puts("recovery.retries=u64:5");
            printf("recovery.strategy=discrete:%s\n", FAST_ID);
        }
    } else if (argc >= 3 && strcmp(argv[1], "get-random") == 0) {
        int width = atoi(argv[2]);
        static const char sample_hex[] = "78563412efcdab90";
        if (width >= 1 && width <= 8) {
            printf("%.*s\n", width * 2, sample_hex);
        }
    }
    return 0;
}

static size_t count_lines(const char *path) {
    FILE *fp = fopen(path, "r");
    assert(fp != NULL);
    size_t lines = 0U;
    int c = 0;
    while ((c = fgetc(fp)) != EOF) {
        if (c == '\n') {
            ++lines;
        }
    }
    fclose(fp);
    return lines;
}

static void test_live_mock_round_trip(const char *self_path) {
    char log_path[] = "/tmp/cg-c-test-live-XXXXXX";
    int fd = mkstemp(log_path);
    assert(fd >= 0);
    close(fd);

    setenv("CRUCIBLE_C_MOCK", "1", 1);
    setenv("CRUCIBLE_C_MOCK_MODE", "ok", 1);
    setenv("CRUCIBLE_C_MOCK_LOG", log_path, 1);
    unsetenv("CRUCIBLE_GUEST_DISABLE");

    crucible_client_options_t opts = CRUCIBLE_CLIENT_OPTIONS_INIT;
    opts.binary_path = self_path;
    crucible_client_t *client = crucible_client_create(&opts);
    assert(client != NULL);
    assert(!crucible_client_is_fallback_active(client));

    crucible_bool_opts_t bool_opts = CRUCIBLE_BOOL_OPTS_INIT;
    bool_opts.default_value = false;
    assert(crucible_register_bool(client, "feature.fast_path", &bool_opts) == CRUCIBLE_OK);

    crucible_u64_opts_t retry_opts = CRUCIBLE_U64_OPTS_INIT;
    retry_opts.min = 1;
    retry_opts.max = 9;
    retry_opts.step = 2;
    retry_opts.default_value = 3;
    retry_opts.unit = "quanta";
    assert(crucible_register_u64(client, "retry.limit", &retry_opts) == CRUCIBLE_OK);

    crucible_discrete_alt_t alts[2] = {
        {FAST_ID, "fast"},
        {SAFE_ID, "safe"},
    };
    crucible_discrete_opts_t policy_opts = {
        .default_id = SAFE_ID,
        .alternatives = alts,
        .alternative_count = 2,
    };
    assert(crucible_register_discrete(client, "recovery.policy", &policy_opts) == CRUCIBLE_OK);

    crucible_group_member_t members[3] = {
        {
            .kind = CRUCIBLE_VALUE_BOOL,
            .name = "recovery.fast",
            .spec.boolean = {.default_value = true},
        },
        {
            .kind = CRUCIBLE_VALUE_U64,
            .name = "recovery.retries",
            .spec.u64 = {.min = 1, .max = 9, .step = 2, .default_value = 3, .unit = "count"},
        },
        {
            .kind = CRUCIBLE_VALUE_DISCRETE,
            .name = "recovery.strategy",
            .spec.discrete = {.default_id = SAFE_ID, .alternatives = alts, .alternative_count = 2},
        },
    };
    crucible_group_opts_t group_opts = CRUCIBLE_GROUP_OPTS_INIT;
    group_opts.node = "router-a";
    group_opts.adapter = "envoy.recovery";
    group_opts.members = members;
    group_opts.member_count = 3;
    assert(crucible_register_group(client, "recovery.bundle", &group_opts) == CRUCIBLE_OK);
    assert(crucible_client_next_register_sequence(client) == 5U);
    assert(crucible_setup_complete(client) == CRUCIBLE_OK);

    bool bval = false;
    assert(crucible_choose_bool(client, "feature.fast_path", "req/1", &bval) == CRUCIBLE_OK);
    assert(bval == true);

    uint64_t uval = 0U;
    assert(crucible_choose_u64(client, "retry.limit", "req/1", &uval) == CRUCIBLE_OK);
    assert(uval == 7U);

    char dval[CRUCIBLE_ALT_ID_BUF_LEN];
    assert(crucible_choose_discrete(client, "recovery.policy", "req/1", dval) == CRUCIBLE_OK);
    assert(strcmp(dval, FAST_ID) == 0);

    crucible_group_value_t gvals[3];
    assert(crucible_choose_group(client, "recovery.bundle", "req/1", gvals, 3) == CRUCIBLE_OK);
    assert(gvals[0].kind == CRUCIBLE_VALUE_BOOL && gvals[0].bool_val == false);
    assert(gvals[1].kind == CRUCIBLE_VALUE_U64 && gvals[1].u64_val == 5U);
    assert(gvals[2].kind == CRUCIBLE_VALUE_DISCRETE && strcmp(gvals[2].discrete_id, FAST_ID) == 0);
    assert(crucible_client_next_request_sequence(client) == 5U);

    uint8_t rbytes[4];
    assert(crucible_random_bytes(client, rbytes, 4, "backoff") == CRUCIBLE_OK);
    assert(rbytes[0] == 0x78 && rbytes[1] == 0x56 && rbytes[2] == 0x34 && rbytes[3] == 0x12);

    uint64_t r64 = 0U;
    assert(crucible_random_u64(client, "backoff", &r64) == CRUCIBLE_OK);
    assert(r64 == UINT64_C(0x90abcdef12345678));

    crucible_kv_t kvs[2] = {{"policy", "fast"}, {"retry", "7"}};
    assert(crucible_event(client, "selection.applied", kvs, 2) == CRUCIBLE_OK);
    assert(crucible_coverage(client, "fast-path") == CRUCIBLE_OK);
    assert(crucible_assert_always(client, "inv.retries", "bounded", true) == CRUCIBLE_OK);
    assert(crucible_assert_sometimes(client, "cov.fast", "exercised", false) == CRUCIBLE_OK);
    assert(crucible_reachable(client, "boot.ready", "ready") == CRUCIBLE_OK);
    assert(crucible_unreachable(client, "bug.dead", "impossible") == CRUCIBLE_OK);
    assert(crucible_test_done(client) == CRUCIBLE_OK);

    assert(count_lines(log_path) == 18U);
    crucible_client_destroy(client);
    unlink(log_path);
}

static void test_fallback_strict_and_validation(const char *self_path) {
    char log_path[] = "/tmp/cg-c-test-fail-XXXXXX";
    int fd = mkstemp(log_path);
    assert(fd >= 0);
    close(fd);

    setenv("CRUCIBLE_C_MOCK", "1", 1);
    setenv("CRUCIBLE_C_MOCK_MODE", "fail", 1);
    setenv("CRUCIBLE_C_MOCK_LOG", log_path, 1);

    crucible_client_options_t opts;
    crucible_client_options_init(&opts);
    opts.binary_path = self_path;
    crucible_client_t *client = crucible_client_create(&opts);
    assert(client != NULL);

    crucible_bool_opts_t bopts = {.default_value = true};
    assert(crucible_register_bool(client, "flag", &bopts) == CRUCIBLE_OK);
    assert(crucible_client_is_fallback_active(client));

    crucible_u64_opts_t uopts;
    crucible_u64_opts_init(&uopts);
    uopts.min = 1;
    uopts.max = 9;
    uopts.step = 2;
    uopts.default_value = 5;
    assert(crucible_register_u64(client, "retries", &uopts) == CRUCIBLE_OK);

    crucible_discrete_alt_t alts[2] = {{FAST_ID, "fast"}, {SAFE_ID, "safe"}};
    crucible_discrete_opts_t dopts = {.default_id = SAFE_ID, .alternatives = alts, .alternative_count = 2};
    assert(crucible_register_discrete(client, "policy", &dopts) == CRUCIBLE_OK);

    bool bval = false;
    assert(crucible_choose_bool(client, "flag", "req/1", &bval) == CRUCIBLE_OK);
    assert(bval == true);

    uint64_t uval = 0U;
    assert(crucible_choose_u64(client, "retries", "req/1", &uval) == CRUCIBLE_OK);
    assert(uval == 5U);

    char dval[CRUCIBLE_ALT_ID_BUF_LEN];
    assert(crucible_choose_discrete(client, "policy", "req/1", dval) == CRUCIBLE_OK);
    assert(strcmp(dval, SAFE_ID) == 0);

    uint64_t r64 = 0U;
    assert(crucible_random_u64(client, "fallback", &r64) == CRUCIBLE_OK);
    assert(count_lines(log_path) == 1U);

    uint64_t reg_before = crucible_client_next_register_sequence(client);
    crucible_u64_opts_t bad_uopts = {.min = 1, .max = 9, .step = 2, .default_value = 4};
    assert(crucible_register_u64(client, "bad.step", &bad_uopts) == CRUCIBLE_ERR_INVALID_ARG);
    assert(crucible_register_bool(client, "bad id!", &bopts) == CRUCIBLE_ERR_INVALID_ARG);
    assert(crucible_register_bool(client, "flag", &bopts) == CRUCIBLE_ERR_DUPLICATE_SELECTABLE);
    assert(crucible_choose_u64(client, "flag", "req/1", &uval) == CRUCIBLE_ERR_KIND_MISMATCH);
    assert(crucible_choose_bool(client, "missing", "req/1", &bval) ==
           CRUCIBLE_ERR_UNKNOWN_SELECTABLE);
    assert(crucible_random_bytes(client, (uint8_t *)&uval, 0, "tag") == CRUCIBLE_ERR_INVALID_ARG);
    assert(crucible_client_next_register_sequence(client) == reg_before);
    assert(strcmp(crucible_strerror(CRUCIBLE_OK), "ok") == 0);

    crucible_client_destroy(client);
    unlink(log_path);

    crucible_client_options_t strict_opts = CRUCIBLE_CLIENT_OPTIONS_INIT;
    strict_opts.binary_path = "/nonexistent/crucible-guest";
    strict_opts.strict = true;
    crucible_client_t *strict_client = crucible_client_create(&strict_opts);
    assert(strict_client != NULL);
    assert(crucible_setup_complete(strict_client) == CRUCIBLE_ERR_TRANSPORT);
    crucible_client_destroy(strict_client);

    setenv("CRUCIBLE_C_MOCK_MODE", "bad-reply", 1);
    unsetenv("CRUCIBLE_C_MOCK_LOG");
    crucible_client_t *bad_client = crucible_client_create(&opts);
    assert(bad_client != NULL);
    crucible_u64_opts_t ok_uopts = {.min = 1, .max = 9, .step = 2, .default_value = 3};
    assert(crucible_register_u64(bad_client, "retries", &ok_uopts) == CRUCIBLE_OK);
    assert(crucible_choose_u64(bad_client, "retries", "req/1", &uval) ==
           CRUCIBLE_ERR_INVALID_REPLY);
    crucible_client_destroy(bad_client);
}

int main(int argc, char **argv) {
    if (getenv("CRUCIBLE_C_MOCK") != NULL) {
        return run_mock_guest(argc, argv);
    }
    test_live_mock_round_trip(argv[0]);
    test_fallback_strict_and_validation(argv[0]);
    puts("C crucible_guest SDK tests passed");
    return 0;
}
