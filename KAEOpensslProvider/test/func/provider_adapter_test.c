/*
 * Copyright 2026 Huawei Technologies Co., Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */
#define OPENSSL_SUPPRESS_DEPRECATED
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
#include <openssl/dh.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/provider.h>

#include "hpre_dh.h"
#include "kae_config.h"
#include "kae_log.h"
#include "sec_ciphers_soft.h"
#include "sec_ciphers_utils.h"
#include "wd_queue_memory.h"

#define CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "Adapter test line %d failed: %s\n", __LINE__, #condition); \
        ERR_print_errors_fp(stderr); \
        exit(1); \
    } \
} while (0)

static int released;

static void release_marker(void *engine)
{
    CHECK(engine == &released);
    released++;
}

static void test_queue_cache(void)
{
    KAE_QUEUE_POOL_HEAD_S *pool = kae_init_queue_pool(WCRYPTO_RSA);
    KAE_QUEUE_DATA_NODE_S *first = NULL;

    CHECK(pool != NULL && kae_get_node_from_pool(NULL) == NULL);
    CHECK(kae_put_node_to_pool(pool, NULL) == 0);
    /* Exercise cache growth without holding a device queue for every slot. */
    for (int i = 0; i <= KAE_QUEUE_POOL_MAX_SIZE; i++) {
        KAE_QUEUE_DATA_NODE_S *node = calloc(1, sizeof(*node));
        CHECK(node != NULL);
        if (i == 0)
            first = node;
        node->engine_ctx = &released;
        CHECK(kae_put_node_to_pool(pool, node) == 1);
    }
    CHECK(pool->pool_use_num == KAE_QUEUE_POOL_MAX_SIZE);
    CHECK(pool->next != NULL && pool->next->pool_use_num == 1);
    CHECK(kae_get_node_from_pool(pool) == first);
    CHECK(kae_put_node_to_pool(pool, first) == 1);
    kae_queue_pool_check_and_release(pool, release_marker);
    CHECK(released == 0);
    pool->kae_queue_pool[0].add_time = time(NULL) - CHECK_QUEUE_TIME_SECONDS - 1;
    pool->next->kae_queue_pool[0].add_time = pool->kae_queue_pool[0].add_time;
    kae_queue_pool_check_and_release(pool, release_marker);
    CHECK(released == 2);
    CHECK(pool->kae_queue_pool[0].node_data == NULL && pool->next->kae_queue_pool[0].node_data == NULL);
    kae_queue_pool_reset(pool);
    CHECK(kae_queue_pool_destroy(&pool, release_marker) == 0 && pool == NULL);
    CHECK(released == KAE_QUEUE_POOL_MAX_SIZE + 1);
    puts("PASS Provider queue cache expansion and expiry");
}

static void *post_semaphore(void *arg)
{
    CHECK(sem_post(arg) == 0);
    return arg;
}

static void test_worker_threads(void)
{
    pthread_t thread;
    sem_t complete;
    void *result = NULL;

    CHECK(sem_init(&complete, 0, 0) == 0);
    CHECK(kae_create_thread_joinable(&thread, NULL, post_semaphore, &complete) > 0);
    CHECK(pthread_join(thread, &result) == 0 && result == &complete);
    CHECK(sem_wait(&complete) == 0);
    CHECK(kae_create_thread(&thread, NULL, post_semaphore, &complete) > 0);
    CHECK(sem_wait(&complete) == 0 && sem_destroy(&complete) == 0);
    puts("PASS Provider worker thread lifecycle");
}

static void test_configuration(void)
{
    const char config[] = "[Other]\nvalue=0\n[LogSection]\nunused=1\ndebug_level= \tdebug \t; comment\n"
                          "embedded=d e b u g; comment\n[Next]\n";
    char file[] = "kae-config.XXXXXX";
    char value[32] = { 0 };
    int fd = mkstemp(file);
    FILE *log = tmpfile();
    char line[256];

    CHECK(fd >= 0 && log != NULL);
    CHECK(write(fd, config, sizeof(config) - 1) == (ssize_t)sizeof(config) - 1 && close(fd) == 0);
    CHECK(kae_drv_get_item(file, "LogSection", "debug_level", value, sizeof("debug") - 1) < 0);
    CHECK(kae_drv_get_item(file, "LogSection", "debug_level", value, sizeof("debug")) == 0);
    CHECK(strcmp(value, "debug") == 0);
    CHECK(kae_drv_get_item(file, "LogSection", "embedded", value, sizeof(value)) == 0);
    CHECK(strcmp(value, "d e b u g") == 0);
    CHECK(kae_drv_get_item(file, "LogSection", "absent", value, sizeof(value)) < 0);
    CHECK(kae_drv_get_item(file, "Missing", "debug_level", value, sizeof(value)) < 0);
    CHECK(unlink(file) == 0);
    CHECK(kae_drv_get_item(file, "LogSection", "debug_level", value, sizeof(value)) < 0);

    g_kae_debug_log_file = log;
    g_kae_log_level = KAE_INFO;
    ENGINE_LOG_LIMIT(KAE_DEBUG, 1, 60, "%s", "hidden");
    ENGINE_LOG_LIMIT(KAE_INFO, 1, 60, "%s", "adapter log marker");
    ENGINE_LOG_LIMIT(KAE_INFO, 1, 60, "%s", "limited");
    rewind(log);
    CHECK(fgets(line, sizeof(line), log) != NULL && strstr(line, "adapter log marker") != NULL);
    CHECK(fgets(line, sizeof(line), log) == NULL);
    g_kae_debug_log_file = NULL;
    g_kae_log_level = KAE_NONE;
    fclose(log);
    puts("PASS Provider configuration and rate-limited logging");
}

static void test_dh_adapter(void)
{
    DH *group = DH_new_by_nid(NID_ffdhe2048);
    DH *hardware = DH_new();
    DH *peer = DH_new();
    const BIGNUM *p;
    BIGNUM *copy_p, *copy_g;
    unsigned char result[256], expected[256];
    int length, reference;

    CHECK(group != NULL && hardware != NULL && peer != NULL);
    DH_get0_pqg(group, &p, NULL, NULL);
    copy_p = BN_dup(p);
    copy_g = BN_new();
    CHECK(copy_p != NULL && copy_g != NULL && BN_set_word(copy_g, 4));
    CHECK(DH_set0_pqg(hardware, copy_p, NULL, copy_g) > 0);
    copy_p = BN_dup(p);
    copy_g = BN_dup(copy_g);
    CHECK(copy_p != NULL && copy_g != NULL && DH_set0_pqg(peer, copy_p, NULL, copy_g) > 0);
    CHECK(DH_set_length(hardware, 225) > 0 && DH_get0_q(hardware) == NULL);
    CHECK(DH_set_length(peer, 225) > 0);
    CHECK(hpre_dh_generate_key(group) > 0 && DH_get0_pub_key(group) != NULL);
    CHECK(hpre_dh_generate_key(hardware) > 0 && DH_get0_pub_key(hardware) != NULL);
    CHECK(DH_generate_key(peer) > 0);
    length = hpre_dh_compute_key(result, DH_get0_pub_key(peer), hardware);
    reference = DH_compute_key(expected, DH_get0_pub_key(hardware), peer);
    CHECK(length == reference && length > 0 && memcmp(result, expected, (size_t)length) == 0);
    DH_free(peer);
    DH_free(hardware);
    DH_free(group);
    puts("PASS Provider DH adapter key generation and agreement");
}

static void test_forked_provider(void)
{
    const unsigned char data[] = "Provider child digest";
    unsigned char software[32], accelerated[32];
    size_t length = 0;
    int status;
    pid_t child = fork();

    CHECK(child >= 0);
    if (child == 0) {
        CHECK(EVP_Q_digest(NULL, "SM3", "provider=default", data, sizeof(data), software, &length) > 0);
        CHECK(length == sizeof(software));
        CHECK(EVP_Q_digest(NULL, "SM3", "provider=kae_provider", data, sizeof(data), accelerated, &length) > 0);
        CHECK(length == sizeof(accelerated) && memcmp(software, accelerated, length) == 0);
        exit(0);
    }
    CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    puts("PASS Provider operation after fork");
}

static int legacy_cipher_init(EVP_CIPHER_CTX *ctx, const unsigned char *key,
    const unsigned char *iv, int enc)
{
    (void)ctx;
    (void)key;
    (void)iv;
    (void)enc;
    return 1;
}

static void test_cipher_state(void)
{
    const unsigned char key[16] = { 0x41 }, iv[16] = { 0x14 };
    EVP_CIPHER *method = EVP_CIPHER_meth_new(NID_aes_128_ctr, 1, sizeof(key));
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    cipher_priv_ctx *state;
    unsigned char *live_iv, end_iv[sizeof(iv)];

    CHECK(ctx != NULL && method != NULL);
    CHECK(sec_ciphers_sw_hw_ctx_sync(ctx, SEC_CIHPER_SYNC_S2W) == KAE_FAIL);
    CHECK(EVP_CIPHER_meth_set_iv_length(method, sizeof(iv)));
    CHECK(EVP_CIPHER_meth_set_impl_ctx_size(method, sizeof(cipher_priv_ctx)));
    CHECK(EVP_CIPHER_meth_set_flags(method, EVP_CIPH_CTR_MODE));
    CHECK(EVP_CIPHER_meth_set_init(method, legacy_cipher_init));
    CHECK(EVP_EncryptInit_ex(ctx, method, NULL, key, iv) > 0);
    state = EVP_CIPHER_CTX_get_cipher_data(ctx);
    live_iv = EVP_CIPHER_CTX_iv_noconst(ctx);
    CHECK(state != NULL && live_iv != NULL);
    CHECK(sec_ciphers_sw_hw_ctx_sync(ctx, SEC_CIHPER_SYNC_S2W) == KAE_SUCCESS);
    CHECK(state->offset == 0 && memcmp(state->iv, iv, sizeof(iv)) == 0);
    memcpy(end_iv, iv, sizeof(iv));
    sec_ciphers_ctr_iv_inc(end_iv, 1);
    memcpy(live_iv, end_iv, sizeof(iv));
    CHECK(EVP_CIPHER_CTX_set_num(ctx, 5) == 1);
    CHECK(sec_ciphers_sw_hw_ctx_sync(ctx, SEC_CIHPER_SYNC_S2W) == KAE_SUCCESS);
    CHECK(state->offset == 5 && memcmp(state->iv, iv, sizeof(iv)) == 0 && state->left_len == 0);
    CHECK(sec_ciphers_sw_hw_ctx_sync(ctx, SEC_CIHPER_SYNC_H2S) == KAE_SUCCESS);
    CHECK(memcmp(live_iv, end_iv, sizeof(iv)) == 0);
    state->do_cipher_len = 16;
    state->offset = 9;
    CHECK(sec_ciphers_sw_hw_ctx_sync(ctx, SEC_CIHPER_SYNC_H2S) == KAE_SUCCESS);
    CHECK(memcmp(live_iv, iv, sizeof(iv)) == 0 && EVP_CIPHER_CTX_get_num(ctx) == 9);
    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_meth_free(method);

    unsigned char block[32] = { 0 }, cipher_iv[16] = { 0 };
    cipher_priv_ctx iv_state = { .c_mode = CBC, .encrypt = OPENSSL_ENCRYPTION, .out = block };
    block[16] = 0x12;
    block[31] = 0x34;
    sec_ciphers_update_iv(&iv_state, sizeof(block));
    CHECK(memcmp(iv_state.iv, block + 16, sizeof(cipher_iv)) == 0);
    iv_state.c_mode = CTR;
    memcpy(iv_state.iv, cipher_iv, sizeof(cipher_iv));
    sec_ciphers_update_iv(&iv_state, sizeof(block));
    cipher_iv[15] = 2;
    CHECK(memcmp(iv_state.iv, cipher_iv, sizeof(cipher_iv)) == 0);
    iv_state.c_mode = OFB;
    sec_ciphers_update_iv(&iv_state, sizeof(block));
    CHECK(memcmp(iv_state.iv, cipher_iv, sizeof(cipher_iv)) == 0);

    CHECK((unsigned int)sec_ciphers_get_cipher_mode(NID_undef) == NO_C_MODE);
    CHECK((unsigned int)sec_ciphers_get_cipher_alg(NID_undef) == NO_C_ALG);
    CHECK(sec_ciphers_sw_get_threshold(NID_undef) == KAE_FAIL);
    puts("PASS Provider legacy cipher state transfer");
}

int main(void)
{
    OSSL_PROVIDER *software, *kae;

    test_queue_cache();
    test_worker_threads();
    test_configuration();
    test_cipher_state();
    software = OSSL_PROVIDER_load(NULL, "default");
    kae = OSSL_PROVIDER_load(NULL, "kae_provider");
    CHECK(software != NULL && kae != NULL);
    test_dh_adapter();
    fflush(stdout);
    test_forked_provider();
    OSSL_PROVIDER_unload(kae);
    OSSL_PROVIDER_unload(software);
    return 0;
}
