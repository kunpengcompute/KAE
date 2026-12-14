/*
 * Copyright 2026 Huawei Technologies Co., Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */
#include <fcntl.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <openssl/async.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/provider.h>
#include <openssl/rand.h>

#include "async_check.h"
#include "async_event.h"
#include "async_fork.h"
#include "kae_log.h"
#include "kae_opensslerr.h"

#define CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "Runtime test line %d failed: %s\n", __LINE__, #condition); \
        ERR_print_errors_fp(stderr); \
        exit(1); \
    } \
} while (0)

static int clear_wait_fd(void *arg)
{
    ASYNC_WAIT_CTX *ctx = ASYNC_get_wait_ctx(ASYNC_get_current_job());
    OSSL_ASYNC_FD fd;
    size_t count = 0;

    (void)arg;
    CHECK(async_clear_async_event_notification_v1() == 1);
    CHECK(async_setup_async_event_notification_v1(0) == 1);
    CHECK(ASYNC_WAIT_CTX_get_all_fds(ctx, &fd, &count) == 1 && count == 1);
    CHECK(async_clear_async_event_notification_v1() == 1);
    CHECK(ASYNC_WAIT_CTX_get_all_fds(ctx, NULL, &count) == 1 && count == 0);
    CHECK(fcntl(fd, F_GETFD) == -1 && errno == EBADF);
    return 1;
}

static int pause_wait_fd(void *arg)
{
    int wake = *(int *)arg;
    int result;

    CHECK(async_setup_async_event_notification_v1(0) == 1);
    result = async_pause_job_v1(ASYNC_get_current_job(), 0);
    CHECK(result == (wake ? 1 : ASYNC_JOB_RESUMED_UNEXPECTEDLY));
    return 1;
}

static void test_async_events(void)
{
    ASYNC_JOB *job = NULL;
    ASYNC_WAIT_CTX *wait = ASYNC_WAIT_CTX_new();
    int result = 0;

    CHECK(wait != NULL && ASYNC_init_thread(2, 0) == 1);
    CHECK(async_setup_async_event_notification_v1(0) == 0);
    CHECK(async_clear_async_event_notification_v1() == 0);
    CHECK(ASYNC_start_job(&job, wait, &result, clear_wait_fd, NULL, 0) == ASYNC_FINISH && result == 1);
    ASYNC_WAIT_CTX_free(wait);
    for (int wake = 0; wake < 2; wake++) {
        wait = ASYNC_WAIT_CTX_new();
        CHECK(wait != NULL);
        CHECK(ASYNC_start_job(&job, wait, &result, pause_wait_fd, &wake, sizeof(wake)) == ASYNC_PAUSE);
        if (wake)
            CHECK(async_wake_job_v1(job, 0) == 1);
        CHECK(ASYNC_start_job(&job, wait, &result, pause_wait_fd, &wake, sizeof(wake)) == ASYNC_FINISH);
        CHECK(result == 1);
        ASYNC_WAIT_CTX_free(wait);
    }
    ASYNC_cleanup_thread();
}

static void test_log_files(void)
{
    unsigned char bytes[9] = { 0x12, 0x34, 0x56 };
    unsigned int words[] = { 0x12345678, 0xfedcba98 };
    char content[4096] = { 0 };
    FILE *saved;

    CHECK(getenv("KAE_TEST_PRIVATE_LOGS") != NULL);
    kae_debug_init_log();
    CHECK(g_kae_debug_log_file != NULL && g_kae_debug_log_file != stderr);
    dump_data("adapter test bytes", bytes, sizeof(bytes));
    dump_bd(words, sizeof(words) / sizeof(words[0]));
    ENGINE_LOG_LIMIT(KAE_ERROR, 1, 0, "%s", "coverage log marker");
    fflush(g_kae_debug_log_file);
    kae_save_log(NULL);
    kae_save_log(g_kae_debug_log_file);
    saved = fopen(KAE_DEBUG_FILE_PATH_OLD, "r");
    CHECK(saved != NULL);
    CHECK(fread(content, 1, sizeof(content) - 1, saved) > 0);
    CHECK(strstr(content, "coverage log marker") != NULL);
    CHECK(strstr(content, "adapter test bytes") != NULL);
    fclose(saved);
    kae_debug_close_log();
    CHECK(g_kae_debug_log_file == stderr);
    CHECK(setenv("KAE_CONF_ENV", "/var/log/missing", 1) == 0);
    kae_debug_init_log();
    CHECK(g_kae_log_level == KAE_ERROR);
    kae_debug_close_log();
    g_kae_log_level = KAE_NONE;
}

static void test_error_strings(void)
{
    unsigned long code;

    CHECK(err_load_kae_strings() == 1 && err_load_kae_strings() == 1);
    KAEerr(KAE_F_HPRE_RSA_KEYGEN, KAE_R_NO_MATCH_DEVICE);
    code = ERR_get_error();
    CHECK(ERR_GET_REASON(code) == KAE_R_NO_MATCH_DEVICE);
    CHECK(ERR_reason_error_string(code) != NULL);
    err_unload_kae_strings();
    CHECK(ERR_reason_error_string(code) == NULL);
    err_unload_kae_strings();
    CHECK(err_load_kae_strings() == 1 && ERR_reason_error_string(code) != NULL);
    err_unload_kae_strings();
}

static void test_provider_with_existing_random_context(void)
{
    const unsigned char data[] = "ordinary software selection";
    unsigned char expected[EVP_MAX_MD_SIZE], actual[EVP_MAX_MD_SIZE], random[16];
    size_t expected_len, actual_len;
    OSSL_PROVIDER *software = OSSL_PROVIDER_load(NULL, "default");
    OSSL_PROVIDER *kae;
    EVP_MD *md;

    CHECK(software != NULL);
    CHECK(RAND_bytes(random, sizeof(random)) == 1);
    kae = OSSL_PROVIDER_load(NULL, "kae_provider");
    CHECK(kae != NULL);
    md = EVP_MD_fetch(NULL, "SM3", NULL);
    CHECK(md != NULL && EVP_MD_get0_provider(md) == software);
    CHECK(EVP_Q_digest(NULL, "SM3", NULL, data, sizeof(data), expected, &expected_len));
    CHECK(EVP_Q_digest(NULL, "SM3", "provider=default", data, sizeof(data), actual, &actual_len));
    CHECK(expected_len == actual_len && memcmp(expected, actual, actual_len) == 0);
    EVP_MD_free(md);
    if (getenv("KAE_TEST_NO_ACCELERATORS") != NULL) {
        EVP_CIPHER *cipher = EVP_CIPHER_fetch(NULL, "AES-256-CBC", "provider=kae_provider");
        CHECK(cipher == NULL);
        EVP_CIPHER_free(cipher);
        md = EVP_MD_fetch(NULL, "SM3", "provider=kae_provider");
        CHECK(md == NULL);
        EVP_MD_free(md);
        ERR_clear_error();
    }
    OSSL_PROVIDER_unload(kae);
    OSSL_PROVIDER_unload(software);
}

int main(void)
{
    test_error_strings();
    if (getenv("KAE_TEST_NO_ACCELERATORS") != NULL) {
        test_provider_with_existing_random_context();
        puts("PASS Provider defaults with no hardware devices");
        return 0;
    }
    test_async_events();
    if (getenv("KAE_TEST_PRIVATE_LOGS") != NULL)
        test_log_files();
    test_provider_with_existing_random_context();
    kae_disable_async();
    CHECK(!kae_is_async_enabled());
    kae_enable_async();
    CHECK(kae_is_async_enabled());
    engine_do_before_fork_handler();
    engine_init_parent_at_fork_handler();
    engine_init_child_at_fork_handler_v1();
    CHECK(kae_checking_q_thread_init() == 1);
    usleep(4 * KAE_QUEUE_CHECKING_INTERVAL);
    puts("PASS Provider async events and queue checker");
    return 0;
}
