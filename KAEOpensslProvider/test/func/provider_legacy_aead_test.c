/*
 * Copyright 2026 Huawei Technologies Co., Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */
#define OPENSSL_SUPPRESS_DEPRECATED
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/async.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/provider.h>

#include "sec_ciphers_aead.h"

#define CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "AEAD test line %d failed: %s\n", __LINE__, #condition); \
        ERR_print_errors_fp(stderr); \
        exit(1); \
    } \
} while (0)

/* The callback is shared with the internal adapter's completion queue. */
void sec_aead_cb(const void *msg, void *tag);

static void test_completion_callback(void)
{
    unsigned char data[] = { 0xa1, 0xb2, 0xc3, 0xd4 };
    unsigned char output[sizeof(data)] = { 0 };
    struct wcrypto_aead_msg message = { .out = data, .out_bytes = sizeof(data) };
    aead_priv_ctx_t priv = { .out_data_buf = output };
    aead_engine_ctx_t engine = { .priv_ctx = &priv };

    sec_aead_cb(NULL, &engine);
    CHECK(output[0] == 0);
    sec_aead_cb(&message, &engine);
    CHECK(memcmp(output, data, sizeof(data)) == 0);
}

static void encrypt(const EVP_CIPHER *cipher, const unsigned char *key, const unsigned char *iv,
    const unsigned char *aad, int aad_len, const unsigned char *message, int message_len,
    unsigned char *out, unsigned char *tag)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int len, tail;

    CHECK(ctx != NULL && EVP_EncryptInit_ex(ctx, cipher, NULL, key, iv) > 0);
    CHECK(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) > 0);
    CHECK(EVP_EncryptUpdate(ctx, NULL, &len, aad, aad_len) > 0);
    CHECK(EVP_EncryptUpdate(ctx, out, &len, message, message_len) > 0);
    CHECK(EVP_EncryptFinal_ex(ctx, out + len, &tail) > 0 && len + tail == message_len);
    CHECK(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, tag) > 0);
    EVP_CIPHER_CTX_free(ctx);
}

static void decrypt(const EVP_CIPHER *cipher, const unsigned char *key, const unsigned char *iv,
    const unsigned char *aad, int aad_len, const unsigned char *in, int in_len,
    unsigned char *out, unsigned char *tag)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int len, tail;

    CHECK(ctx != NULL && EVP_DecryptInit_ex(ctx, cipher, NULL, key, iv) > 0);
    CHECK(EVP_DecryptUpdate(ctx, NULL, &len, aad, aad_len) > 0);
    CHECK(EVP_DecryptUpdate(ctx, out, &len, in, in_len) > 0);
    CHECK(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, tag) > 0);
    CHECK(EVP_DecryptFinal_ex(ctx, out + len, &tail) > 0 && len + tail == in_len);
    EVP_CIPHER_CTX_free(ctx);
}

static void test_ctrl(EVP_CIPHER *legacy, const unsigned char *key, const unsigned char *iv)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    unsigned char tag[16] = { 0 };
    int length = 0;

    CHECK(ctx != NULL && EVP_EncryptInit_ex(ctx, legacy, NULL, key, iv) > 0);
    CHECK(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 8, NULL) <= 0);
    CHECK(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, sizeof(tag), tag) <= 0);
    CHECK(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 0, tag) <= 0);
    CHECK(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, sizeof(tag), NULL) <= 0);
    CHECK(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GET_IVLEN, 0, &length) > 0);
    CHECK(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GET_RC2_KEY_BITS, 0, &length) <= 0);
    ERR_clear_error();
    EVP_CIPHER_CTX_free(ctx);

    ctx = EVP_CIPHER_CTX_new();
    CHECK(ctx != NULL && EVP_DecryptInit_ex(ctx, legacy, NULL, key, iv) > 0);
    CHECK(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, sizeof(tag), tag) <= 0);
    CHECK(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, sizeof(tag), NULL) <= 0);
    ERR_clear_error();
    EVP_CIPHER_CTX_free(ctx);
}

static void test_unavailable_context(const unsigned char *key, const unsigned char *iv)
{
    EVP_CIPHER *legacy = sec_ciphers_set_gcm_method(NID_aes_128_gcm);
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();

    CHECK(legacy != NULL && ctx != NULL);
    CHECK(EVP_EncryptInit_ex(ctx, legacy, NULL, key, iv) <= 0);
    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_meth_free(legacy);
    ERR_clear_error();
}

static int test_rejected_request(void *unused)
{
    const unsigned char key[16] = { 0x11 }, iv[12] = { 0x22 };
    const unsigned char aad[16] = { 0x33 }, message[16] = { 0x44 };
    unsigned char output[32];
    EVP_CIPHER *legacy = sec_ciphers_set_gcm_method(NID_aes_128_gcm);
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int first, tail;

    (void)unused;
    CHECK(ctx != NULL && legacy != NULL);
    CHECK(EVP_EncryptInit_ex(ctx, legacy, NULL, key, iv) > 0);
    CHECK(EVP_EncryptUpdate(ctx, NULL, &first, aad, sizeof(aad)) > 0);
    CHECK(EVP_EncryptUpdate(ctx, output, &first, message, sizeof(message)) > 0);
    CHECK(EVP_EncryptFinal_ex(ctx, output + first, &tail) <= 0);
    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_meth_free(legacy);
    ERR_clear_error();
    return 1;
}

static void test_rejected_requests(void)
{
    ASYNC_JOB *job = NULL;
    ASYNC_WAIT_CTX *wait = ASYNC_WAIT_CTX_new();
    int result;

    CHECK(test_rejected_request(NULL));
    CHECK(wait != NULL && ASYNC_init_thread(1, 0) == 1);
    CHECK(ASYNC_start_job(&job, wait, &result, test_rejected_request, NULL, 0) == ASYNC_FINISH);
    CHECK(result == 1);
    ASYNC_WAIT_CTX_free(wait);
    ASYNC_cleanup_thread();
}

int main(void)
{
    const unsigned char key[32] = { 0, 1, 2, 3 };
    unsigned char iv[12] = { 0, 1, 2, 3, 4 };
    const unsigned char aad[16] = { 0xa1, 0x02, 0x03, 0xff };
    const unsigned char plaintext[16] = { 0x17, 0x2e, 0x39, 0x4a };
    const EVP_CIPHER *const software[] = { EVP_aes_128_gcm(), EVP_aes_192_gcm(), EVP_aes_256_gcm() };
    const int nids[] = { NID_aes_128_gcm, NID_aes_192_gcm, NID_aes_256_gcm };
    unsigned char encrypted[64], expected[64], output[64], actual_tag[16], expected_tag[16];

    CHECK(wd_aead_init_qnode_pool() == KAE_SUCCESS);
    CHECK(wd_aead_get_qnode_pool() != NULL);
    CHECK(sec_ciphers_set_gcm_method(NID_undef) == NULL);
    if (getenv("KAE_TEST_AEAD_CONTEXT_UNAVAILABLE") != NULL) {
        test_unavailable_context(key, iv);
        wd_aead_uninit_qnode_pool();
        puts("PASS Provider legacy AES-GCM cleanup after refused context");
        return 0;
    }
    if (getenv("KAE_TEST_AEAD_REQUEST_REJECTED") != NULL) {
        test_rejected_requests();
        wd_aead_uninit_qnode_pool();
        puts("PASS Provider legacy AES-GCM handling after a refused request");
        return 0;
    }
    test_completion_callback();
    for (size_t i = 0; i < sizeof(nids) / sizeof(nids[0]); i++) {
        EVP_CIPHER *legacy = sec_ciphers_set_gcm_method(nids[i]);
        CHECK(legacy != NULL && EVP_CIPHER_get_key_length(legacy) == (int)(16 + i * 8));
        iv[11] = (unsigned char)i;
        encrypt(software[i], key, iv, aad, sizeof(aad), plaintext, sizeof(plaintext), expected, expected_tag);
        encrypt(legacy, key, iv, aad, sizeof(aad), plaintext, sizeof(plaintext), encrypted, actual_tag);
        CHECK(memcmp(encrypted, expected, sizeof(plaintext)) == 0);
        CHECK(memcmp(actual_tag, expected_tag, sizeof(actual_tag)) == 0);
        decrypt(legacy, key, iv, aad, sizeof(aad), expected, sizeof(plaintext), output, expected_tag);
        CHECK(memcmp(output, plaintext, sizeof(plaintext)) == 0);
        if (i == 0)
            test_ctrl(legacy, key, iv);
        EVP_CIPHER_meth_free(legacy);
    }
    wd_aead_uninit_qnode_pool();
    puts("PASS Provider legacy AES-GCM adapter");
    return 0;
}
