/*
 * Copyright 2026 Huawei Technologies Co., Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/async.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/provider.h>

#define KAE "provider=kae_provider"
#define SOFTWARE "provider=default"
#define CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "Request rejection test line %d failed: %s\n", __LINE__, #condition); \
        ERR_print_errors_fp(stderr); \
        exit(1); \
    } \
} while (0)

extern unsigned int kae_test_rejected_requests(void) __attribute__((weak));

static void test_digests(void)
{
    const char *names[] = { "SM3", "MD5" };
    unsigned char data[16384] = { 0x34 };

    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        unsigned char expected[EVP_MAX_MD_SIZE], digest[EVP_MAX_MD_SIZE];
        size_t length = 0;
        unsigned int produced = 0;
        EVP_MD *md = EVP_MD_fetch(NULL, names[i], KAE);

        CHECK(md != NULL && EVP_Q_digest(NULL, names[i], SOFTWARE, data, sizeof(data), expected, &length));
        if (EVP_Digest(data, sizeof(data), digest, &produced, md, NULL) == 1)
            CHECK(produced == length && memcmp(digest, expected, length) == 0);
        ERR_clear_error();
        EVP_MD_free(md);
    }
}

static EVP_PKEY *generate_key(const char *type, const char *group)
{
    EVP_PKEY_CTX *gen = EVP_PKEY_CTX_new_from_name(NULL, type, SOFTWARE);
    EVP_PKEY *key = NULL;

    CHECK(gen != NULL && EVP_PKEY_keygen_init(gen) > 0);
    if (group != NULL)
        CHECK(EVP_PKEY_CTX_set_group_name(gen, group) > 0);
    CHECK(EVP_PKEY_generate(gen, &key) > 0);
    EVP_PKEY_CTX_free(gen);
    return key;
}

static void test_signature(EVP_PKEY *key, const EVP_MD *md)
{
    EVP_PKEY_CTX *reference = EVP_PKEY_CTX_new_from_pkey(NULL, key, SOFTWARE);
    EVP_PKEY_CTX *op = EVP_PKEY_CTX_new_from_pkey(NULL, key, KAE);
    unsigned char digest[32] = { 0x43 }, sig[512], actual[512];
    size_t siglen = sizeof(sig), actual_len = sizeof(actual);

    CHECK(reference != NULL && op != NULL);
    CHECK(EVP_PKEY_sign_init(reference) > 0 && EVP_PKEY_CTX_set_signature_md(reference, md) > 0);
    CHECK(EVP_PKEY_sign(reference, sig, &siglen, digest, sizeof(digest)) > 0);
    CHECK(EVP_PKEY_sign_init(op) > 0 && EVP_PKEY_CTX_set_signature_md(op, md) > 0);
    int sign_result = EVP_PKEY_sign(op, actual, &actual_len, digest, sizeof(digest));
    ERR_clear_error();
    CHECK(EVP_PKEY_verify_init(reference) > 0 && EVP_PKEY_CTX_set_signature_md(reference, md) > 0);
    if (sign_result > 0) {
        CHECK(actual_len <= sizeof(actual));
        CHECK(EVP_PKEY_verify(reference, actual, actual_len, digest, sizeof(digest)) == 1);
    }
    CHECK(EVP_PKEY_verify(reference, sig, siglen, digest, sizeof(digest)) == 1);
    CHECK(EVP_PKEY_verify_init(op) > 0 && EVP_PKEY_CTX_set_signature_md(op, md) > 0);
    (void)EVP_PKEY_verify(op, sig, siglen, digest, sizeof(digest));
    digest[0] ^= 1;
    CHECK(EVP_PKEY_verify(op, sig, siglen, digest, sizeof(digest)) <= 0);
    ERR_clear_error();
    EVP_PKEY_CTX_free(op);
    EVP_PKEY_CTX_free(reference);
}

static void test_encryption(EVP_PKEY *key)
{
    EVP_PKEY_CTX *reference = EVP_PKEY_CTX_new_from_pkey(NULL, key, SOFTWARE);
    EVP_PKEY_CTX *op = EVP_PKEY_CTX_new_from_pkey(NULL, key, KAE);
    const unsigned char input[] = "A request rejected before submission";
    unsigned char ciphertext[512], actual[512], plaintext[512];
    size_t clen = sizeof(ciphertext), actual_len = sizeof(actual), len = sizeof(plaintext);
    int enc_result;

    CHECK(reference != NULL && op != NULL);
    CHECK(EVP_PKEY_encrypt_init(reference) > 0);
    CHECK(EVP_PKEY_encrypt(reference, ciphertext, &clen, input, sizeof(input)) > 0);
    CHECK(EVP_PKEY_encrypt_init(op) > 0);
    enc_result = EVP_PKEY_encrypt(op, actual, &actual_len, input, sizeof(input));
    ERR_clear_error();
    CHECK(EVP_PKEY_decrypt_init(reference) > 0);
    if (enc_result > 0) {
        CHECK(actual_len <= sizeof(actual));
        CHECK(EVP_PKEY_decrypt(reference, plaintext, &len, actual, actual_len) > 0);
        CHECK(len == sizeof(input) && memcmp(plaintext, input, len) == 0);
    }
    CHECK(EVP_PKEY_decrypt_init(op) > 0);
    len = sizeof(plaintext);
    if (EVP_PKEY_decrypt(op, plaintext, &len, ciphertext, clen) > 0)
        CHECK(len == sizeof(input) && memcmp(plaintext, input, len) == 0);
    ERR_clear_error();
    EVP_PKEY_CTX_free(op);
    EVP_PKEY_CTX_free(reference);
}

static void test_dh(void)
{
    EVP_PKEY *key = generate_key("DH", "ffdhe2048");
    EVP_PKEY *peer = generate_key("DH", "ffdhe2048");
    EVP_PKEY_CTX *reference = EVP_PKEY_CTX_new_from_pkey(NULL, peer, SOFTWARE);
    EVP_PKEY_CTX *op = EVP_PKEY_CTX_new_from_pkey(NULL, key, KAE);
    unsigned char expected[256], actual[256];
    size_t size = sizeof(expected), actual_len = sizeof(actual);

    CHECK(reference != NULL && op != NULL);
    CHECK(EVP_PKEY_derive_init(reference) > 0 && EVP_PKEY_derive_set_peer(reference, key) > 0);
    CHECK(EVP_PKEY_derive(reference, expected, &size) > 0);
    CHECK(EVP_PKEY_derive_init(op) > 0 && EVP_PKEY_derive_set_peer(op, peer) > 0);
    if (EVP_PKEY_derive(op, actual, &actual_len) > 0)
        CHECK(actual_len == size && memcmp(actual, expected, size) == 0);
    ERR_clear_error();
    EVP_PKEY_CTX_free(op);
    EVP_PKEY_CTX_free(reference);
    EVP_PKEY_free(peer);
    EVP_PKEY_free(key);
}

struct request_keys {
    EVP_PKEY *rsa;
    EVP_PKEY *sm2;
};

static int test_requests(void *arg)
{
    struct request_keys *keys = arg;

    test_digests();
    test_signature(keys->rsa, EVP_sha256());
    test_signature(keys->sm2, EVP_sm3());
    test_encryption(keys->rsa);
    test_encryption(keys->sm2);
    test_dh();
    return 1;
}

int main(void)
{
    OSSL_PROVIDER *software = OSSL_PROVIDER_load(NULL, "default");
    OSSL_PROVIDER *kae = OSSL_PROVIDER_load(NULL, "kae_provider");
    struct request_keys keys;
    ASYNC_JOB *job = NULL;
    ASYNC_WAIT_CTX *wait = ASYNC_WAIT_CTX_new();
    int result;
    unsigned int requests;

    CHECK(software != NULL && kae != NULL && kae_test_rejected_requests != NULL);
    keys.rsa = generate_key("RSA", NULL);
    keys.sm2 = generate_key("SM2", "SM2");
    requests = kae_test_rejected_requests();
    CHECK(test_requests(&keys) == 1);
    CHECK(kae_test_rejected_requests() > requests);
    requests = kae_test_rejected_requests();
    CHECK(wait != NULL && ASYNC_init_thread(1, 0) == 1);
    CHECK(ASYNC_start_job(&job, wait, &result, test_requests, &keys, sizeof(keys)) == ASYNC_FINISH);
    CHECK(result == 1 && kae_test_rejected_requests() > requests);
    ASYNC_WAIT_CTX_free(wait);
    ASYNC_cleanup_thread();
    EVP_PKEY_free(keys.sm2);
    EVP_PKEY_free(keys.rsa);
    OSSL_PROVIDER_unload(kae);
    OSSL_PROVIDER_unload(software);
    puts("PASS Provider digest and public-key handling after synchronous and asynchronous rejection");
    return 0;
}
