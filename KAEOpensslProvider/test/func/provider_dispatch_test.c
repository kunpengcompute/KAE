/*
 * Copyright 2026 Huawei Technologies Co., Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/provider.h>
#include "prov_packet.h"

#define CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "Dispatch test line %d failed: %s\n", __LINE__, #condition); \
        ERR_print_errors_fp(stderr); \
        exit(1); \
    } \
} while (0)

static _Thread_local const char *allocation_file;
static _Thread_local unsigned int skip_allocations;
static _Thread_local unsigned int sm2_allocations;

static void *test_malloc(size_t size, const char *file, int line)
{
    const char *base = file == NULL ? NULL : strrchr(file, '/');

    (void)line;
    if (file != NULL && strcmp(base == NULL ? file : base + 1, "prov_sm2.c") == 0)
        sm2_allocations++;
    if (allocation_file != NULL && file != NULL && strcmp(base == NULL ? file : base + 1, allocation_file) == 0 &&
        skip_allocations-- == 0) {
        allocation_file = NULL;
        return NULL;
    }
    return malloc(size);
}

static void *test_realloc(void *buffer, size_t size, const char *file, int line)
{
    (void)file;
    (void)line;
    return realloc(buffer, size);
}

static void test_free(void *buffer, const char *file, int line)
{
    (void)file;
    (void)line;
    free(buffer);
}

static void fail_provider_allocation(const char *file, unsigned int skip)
{
    CHECK(allocation_file == NULL);
    allocation_file = file;
    skip_allocations = skip;
}

static const OSSL_DISPATCH *algorithm_dispatch(const OSSL_ALGORITHM *list, const char *name)
{
    size_t len = strlen(name);

    for (; list != NULL && list->algorithm_names != NULL; list++) {
        const char *part = list->algorithm_names;
        for (;;) {
            const char *end = strchr(part, ':');
            size_t bytes = end != NULL ? (size_t)(end - part) : strlen(part);
            if (bytes == len && strncmp(part, name, len) == 0)
                return list->implementation;
            if (end == NULL)
                break;
            part = end + 1;
        }
    }
    CHECK(0);
    return NULL;
}

static const OSSL_DISPATCH *callback(const OSSL_DISPATCH *dispatch, int function)
{
    while (dispatch->function_id != 0 && dispatch->function_id != function)
        dispatch++;
    return dispatch->function_id == function ? dispatch : NULL;
}

static const OSSL_DISPATCH *required(const OSSL_DISPATCH *dispatch, int function)
{
    const OSSL_DISPATCH *entry = callback(dispatch, function);
    CHECK(entry != NULL);
    return entry;
}

static EVP_PKEY *reference_key(const char *name, const char *group)
{
    EVP_PKEY_CTX *gen = EVP_PKEY_CTX_new_from_name(NULL, name, "provider=default");
    EVP_PKEY *key = NULL;

    CHECK(gen != NULL && EVP_PKEY_keygen_init(gen) > 0);
    if (group != NULL)
        CHECK(EVP_PKEY_CTX_set_group_name(gen, group) > 0);
    CHECK(EVP_PKEY_generate(gen, &key) > 0);
    EVP_PKEY_CTX_free(gen);
    return key;
}

static int exported(const OSSL_PARAM params[], void *arg)
{
    unsigned int *calls = arg;
    CHECK(params != NULL && params[0].key != NULL);
    *calls += 1;
    return 1;
}

static void test_key_dispatch(OSSL_PROVIDER *kae, OSSL_PROVIDER *software,
    const char *name, const char *group)
{
    int nocache = 0;
    const int selection = OSSL_KEYMGMT_SELECT_ALL;
    const OSSL_ALGORITHM *list = OSSL_PROVIDER_query_operation(kae, OSSL_OP_KEYMGMT, &nocache);
    const OSSL_ALGORITHM *reference = OSSL_PROVIDER_query_operation(software, OSSL_OP_KEYMGMT, &nocache);
    const OSSL_DISPATCH *ops = algorithm_dispatch(list, name);
    const OSSL_DISPATCH *expected = algorithm_dispatch(reference, name);
    void *provider_ctx = OSSL_PROVIDER_get0_provider_ctx(kae);
    EVP_PKEY *key = reference_key(name, group);
    void *data, *gen, *handle, *loaded;
    OSSL_PARAM *params = NULL;
    const OSSL_PARAM empty[] = { OSSL_PARAM_END };
    unsigned int export_calls = 0;

#define KEY_OP(name, id) OSSL_FUNC_keymgmt_##name(required(ops, OSSL_FUNC_KEYMGMT_##id))
    CHECK(EVP_PKEY_todata(key, EVP_PKEY_KEYPAIR, &params) > 0);
    data = KEY_OP(new, NEW)(provider_ctx);
    CHECK(data != NULL && KEY_OP(import, IMPORT)(data, selection, params) > 0);
    CHECK(KEY_OP(export_types, EXPORT_TYPES)(selection) != NULL);
    CHECK(KEY_OP(export, EXPORT)(data, selection, exported, &export_calls) > 0 && export_calls == 1);
    CHECK((KEY_OP(settable_params, SETTABLE_PARAMS)(provider_ctx) != NULL) ==
        (callback(expected, OSSL_FUNC_KEYMGMT_SETTABLE_PARAMS) != NULL));
    CHECK((KEY_OP(set_params, SET_PARAMS)(data, empty) > 0) ==
        (callback(expected, OSSL_FUNC_KEYMGMT_SET_PARAMS) != NULL));

    handle = KEY_OP(dup, DUP)(data, selection);
    CHECK(handle != NULL);
    loaded = KEY_OP(load, LOAD)(&handle, sizeof(handle));
    CHECK(loaded != NULL && handle == NULL);
    CHECK(KEY_OP(match, MATCH)(data, loaded, OSSL_KEYMGMT_SELECT_PUBLIC_KEY) > 0);
    KEY_OP(free, FREE)(loaded);

    gen = KEY_OP(gen_init, GEN_INIT)(provider_ctx, OSSL_KEYMGMT_SELECT_KEYPAIR, NULL);
    CHECK(gen != NULL);
    CHECK((KEY_OP(gen_set_template, GEN_SET_TEMPLATE)(gen, data) > 0) ==
        (callback(expected, OSSL_FUNC_KEYMGMT_GEN_SET_TEMPLATE) != NULL));
    KEY_OP(gen_cleanup, GEN_CLEANUP)(gen);
    KEY_OP(free, FREE)(data);
#undef KEY_OP
    OSSL_PARAM_free(params);
    EVP_PKEY_free(key);
    OSSL_PROVIDER_unquery_operation(software, OSSL_OP_KEYMGMT, reference);
    OSSL_PROVIDER_unquery_operation(kae, OSSL_OP_KEYMGMT, list);
}

static void test_sm2_allocations(OSSL_PROVIDER *kae)
{
    int nocache = 0;
    const OSSL_ALGORITHM *signatures = OSSL_PROVIDER_query_operation(kae, OSSL_OP_SIGNATURE, &nocache);
    const OSSL_ALGORITHM *ciphers = OSSL_PROVIDER_query_operation(kae, OSSL_OP_ASYM_CIPHER, &nocache);
    const OSSL_DISPATCH *sig = algorithm_dispatch(signatures, "SM2");
    const OSSL_DISPATCH *asym = algorithm_dispatch(ciphers, "SM2");
    OSSL_FUNC_signature_newctx_fn *new_sign = OSSL_FUNC_signature_newctx(required(sig, OSSL_FUNC_SIGNATURE_NEWCTX));
    OSSL_FUNC_asym_cipher_newctx_fn *new_cipher = OSSL_FUNC_asym_cipher_newctx(required(asym, OSSL_FUNC_ASYM_CIPHER_NEWCTX));
    OSSL_FUNC_signature_dupctx_fn *dup_sign = OSSL_FUNC_signature_dupctx(required(sig, OSSL_FUNC_SIGNATURE_DUPCTX));
    OSSL_FUNC_asym_cipher_dupctx_fn *dup_cipher = OSSL_FUNC_asym_cipher_dupctx(required(asym, OSSL_FUNC_ASYM_CIPHER_DUPCTX));
    void *provider_ctx = OSSL_PROVIDER_get0_provider_ctx(kae);
    void *sign, *cipher, *copy;

    /* Session allocation is now lazy. Count actual allocations for each operation. */
    sm2_allocations = 0;
    CHECK((sign = new_sign(provider_ctx, NULL)) != NULL);
    unsigned int sign_allocs = sm2_allocations;
    sm2_allocations = 0;
    CHECK((cipher = new_cipher(provider_ctx)) != NULL);
    unsigned int cipher_allocs = sm2_allocations;
    CHECK(sign_allocs > 0 && cipher_allocs > 0);
    OSSL_FUNC_signature_freectx(required(sig, OSSL_FUNC_SIGNATURE_FREECTX))(sign);
    OSSL_FUNC_asym_cipher_freectx(required(asym, OSSL_FUNC_ASYM_CIPHER_FREECTX))(cipher);
    for (unsigned int i = 0; i < sign_allocs; i++) {
        fail_provider_allocation("prov_sm2.c", i);
        CHECK(new_sign(provider_ctx, NULL) == NULL && allocation_file == NULL);
        ERR_clear_error();
    }
    for (unsigned int i = 0; i < cipher_allocs; i++) {
        fail_provider_allocation("prov_sm2.c", i);
        CHECK(new_cipher(provider_ctx) == NULL && allocation_file == NULL);
        ERR_clear_error();
    }
    CHECK((sign = new_sign(provider_ctx, NULL)) != NULL);
    CHECK((cipher = new_cipher(provider_ctx)) != NULL);
    sm2_allocations = 0;
    CHECK((copy = dup_sign(sign)) != NULL);
    unsigned int sign_dups = sm2_allocations;
    OSSL_FUNC_signature_freectx(required(sig, OSSL_FUNC_SIGNATURE_FREECTX))(copy);
    sm2_allocations = 0;
    CHECK((copy = dup_cipher(cipher)) != NULL);
    unsigned int cipher_dups = sm2_allocations;
    OSSL_FUNC_asym_cipher_freectx(required(asym, OSSL_FUNC_ASYM_CIPHER_FREECTX))(copy);
    CHECK(sign_dups > 0 && cipher_dups > 0);
    printf("SM2 sign/cipher allocations: new %u/%u dup %u/%u\n", sign_allocs, cipher_allocs, sign_dups, cipher_dups);
    for (unsigned int i = 0; i < sign_dups; i++) {
        fail_provider_allocation("prov_sm2.c", i);
        CHECK(dup_sign(sign) == NULL && allocation_file == NULL);
        ERR_clear_error();
    }
    for (unsigned int i = 0; i < cipher_dups; i++) {
        fail_provider_allocation("prov_sm2.c", i);
        CHECK(dup_cipher(cipher) == NULL && allocation_file == NULL);
        ERR_clear_error();
    }
    CHECK((copy = dup_sign(sign)) != NULL);
    OSSL_FUNC_signature_freectx(required(sig, OSSL_FUNC_SIGNATURE_FREECTX))(copy);
    OSSL_FUNC_signature_freectx(required(sig, OSSL_FUNC_SIGNATURE_FREECTX))(sign);
    CHECK((copy = dup_cipher(cipher)) != NULL);
    OSSL_FUNC_asym_cipher_freectx(required(asym, OSSL_FUNC_ASYM_CIPHER_FREECTX))(copy);
    OSSL_FUNC_asym_cipher_freectx(required(asym, OSSL_FUNC_ASYM_CIPHER_FREECTX))(cipher);
    OSSL_PROVIDER_unquery_operation(kae, OSSL_OP_ASYM_CIPHER, ciphers);
    OSSL_PROVIDER_unquery_operation(kae, OSSL_OP_SIGNATURE, signatures);
}

static void test_packet_allocations(void)
{
    WPACKET packet;
    unsigned char buffer[32];

    fail_provider_allocation("prov_packet.c", 0);
    CHECK(WPACKET_init_static_len(&packet, buffer, sizeof(buffer), 1) == 0 && allocation_file == NULL);
    ERR_clear_error();
    CHECK(WPACKET_init_static_len(&packet, buffer, sizeof(buffer), 1));
    fail_provider_allocation("prov_packet.c", 0);
    CHECK(WPACKET_start_sub_packet_len__(&packet, 1) == 0 && allocation_file == NULL);
    ERR_clear_error();
    CHECK(WPACKET_finish(&packet));
    WPACKET_cleanup(&packet);
    CHECK(WPACKET_init_static_len(&packet, buffer, 1, 2) <= 0);
    WPACKET_cleanup(&packet);
    CHECK(WPACKET_init_static_len(&packet, buffer, sizeof(buffer), 1));
    CHECK(WPACKET_set_max_size(&packet, 2));
    CHECK(WPACKET_start_sub_packet_len__(&packet, 2) <= 0);
    WPACKET_cleanup(&packet);
    CHECK(WPACKET_init_static_len(&packet, buffer, 2, 1));
    CHECK(WPACKET_put_bytes_u8(&packet, 0x01));
    CHECK(WPACKET_finish(&packet) && buffer[0] == 1 && buffer[1] == 1);
    WPACKET_cleanup(&packet);
}

static void test_dh_allocations(OSSL_PROVIDER *kae)
{
    int nocache = 0;
    const OSSL_ALGORITHM *exchange = OSSL_PROVIDER_query_operation(kae, OSSL_OP_KEYEXCH, &nocache);
    const OSSL_DISPATCH *ops = algorithm_dispatch(exchange, "DH");
    OSSL_FUNC_keyexch_newctx_fn *create = OSSL_FUNC_keyexch_newctx(required(ops, OSSL_FUNC_KEYEXCH_NEWCTX));
    OSSL_FUNC_keyexch_dupctx_fn *duplicate = OSSL_FUNC_keyexch_dupctx(required(ops, OSSL_FUNC_KEYEXCH_DUPCTX));
    OSSL_FUNC_keyexch_freectx_fn *release = OSSL_FUNC_keyexch_freectx(required(ops, OSSL_FUNC_KEYEXCH_FREECTX));
    void *provider = OSSL_PROVIDER_get0_provider_ctx(kae);
    void *ctx, *copy;

    fail_provider_allocation("prov_dh.c", 0);
    CHECK(create(provider) == NULL && allocation_file == NULL);
    ERR_clear_error();
    CHECK((ctx = create(provider)) != NULL);
    fail_provider_allocation("prov_dh.c", 0);
    CHECK(duplicate(ctx) == NULL && allocation_file == NULL);
    ERR_clear_error();
    CHECK((copy = duplicate(ctx)) != NULL);
    release(copy);
    release(ctx);
    OSSL_PROVIDER_unquery_operation(kae, OSSL_OP_KEYEXCH, exchange);
}

static void test_digest_dispatch(OSSL_PROVIDER *kae)
{
    int nocache = 0;
    const OSSL_ALGORITHM *list = OSSL_PROVIDER_query_operation(kae, OSSL_OP_DIGEST, &nocache);
    const OSSL_DISPATCH *ops = algorithm_dispatch(list, "SM3");
    const unsigned char input[] = "provider digest dispatch";
    unsigned char expected[32], actual[32];
    size_t expected_len = 0, actual_len = 0;
    void *provider = OSSL_PROVIDER_get0_provider_ctx(kae);
    void *ctx;

#define DIGEST_OP(name, id) OSSL_FUNC_digest_##name(required(ops, OSSL_FUNC_DIGEST_##id))
    CHECK(EVP_Q_digest(NULL, "SM3", "provider=default", input, sizeof(input), expected, &expected_len));
    CHECK(DIGEST_OP(digest, DIGEST)(provider, input, sizeof(input), actual, &actual_len, sizeof(actual)) > 0);
    CHECK(actual_len == expected_len && memcmp(expected, actual, actual_len) == 0);
    CHECK((ctx = DIGEST_OP(newctx, NEWCTX)(provider)) != NULL);
    CHECK(DIGEST_OP(init, INIT)(ctx, NULL) > 0);
    fail_provider_allocation("prov_digest.c", 0);
    CHECK(DIGEST_OP(update, UPDATE)(ctx, input, sizeof(input)) <= 0 && allocation_file == NULL);
    ERR_clear_error();
    CHECK(DIGEST_OP(update, UPDATE)(ctx, input, sizeof(input)) > 0);
    for (unsigned int i = 0; i < 2; i++) {
        fail_provider_allocation("prov_digest.c", i);
        CHECK(DIGEST_OP(dupctx, DUPCTX)(ctx) == NULL && allocation_file == NULL);
        ERR_clear_error();
    }
    CHECK(DIGEST_OP(final, FINAL)(ctx, actual, &actual_len, 1) <= 0);
    CHECK(DIGEST_OP(final, FINAL)(ctx, actual, &actual_len, sizeof(actual)) > 0);
    CHECK(actual_len == expected_len && memcmp(expected, actual, actual_len) == 0);
    DIGEST_OP(freectx, FREECTX)(ctx);
#undef DIGEST_OP
    OSSL_PROVIDER_unquery_operation(kae, OSSL_OP_DIGEST, list);
}

static void test_cipher_dispatch(OSSL_PROVIDER *kae, const char *name)
{
    int nocache = 0;
    const OSSL_ALGORITHM *list = OSSL_PROVIDER_query_operation(kae, OSSL_OP_CIPHER, &nocache);
    const OSSL_DISPATCH *ops = algorithm_dispatch(list, name);
    const unsigned char key[32] = { 0x56 }, iv[16] = { 0x78 }, input[32] = { 0x92 };
    unsigned char actual[48], expected[48];
    size_t written = 0;
    int count;
    EVP_CIPHER_CTX *sw = EVP_CIPHER_CTX_new();
    EVP_CIPHER *cipher = EVP_CIPHER_fetch(NULL, name, "provider=default");
    void *provider = OSSL_PROVIDER_get0_provider_ctx(kae);
    void *ctx;

#define CIPHER_OP(name, id) OSSL_FUNC_cipher_##name(required(ops, OSSL_FUNC_CIPHER_##id))
    CHECK(sw != NULL && cipher != NULL && EVP_EncryptInit_ex2(sw, cipher, key, iv, NULL) > 0);
    CHECK(EVP_EncryptUpdate(sw, expected, &count, input, sizeof(input)) > 0 && count == sizeof(input));
    fail_provider_allocation("prov_cipher.h", 0);
    CHECK(CIPHER_OP(newctx, NEWCTX)(provider) == NULL && allocation_file == NULL);
    ERR_clear_error();
    CHECK((ctx = CIPHER_OP(newctx, NEWCTX)(provider)) != NULL);
    CHECK(CIPHER_OP(encrypt_init, ENCRYPT_INIT)(ctx, key, sizeof(key) / 2, iv, sizeof(iv), NULL) <= 0);
    CHECK(CIPHER_OP(encrypt_init, ENCRYPT_INIT)(ctx, key, sizeof(key), iv, sizeof(iv) - 1, NULL) <= 0);
    CHECK(CIPHER_OP(encrypt_init, ENCRYPT_INIT)(ctx, key, sizeof(key), iv, sizeof(iv), NULL) > 0);
    CHECK(CIPHER_OP(update, UPDATE)(ctx, actual, &written, sizeof(actual), input, 0) > 0 && written == 0);
    CHECK(CIPHER_OP(update, UPDATE)(ctx, actual, &written, 1, input, sizeof(input)) <= 0);
    CHECK(CIPHER_OP(cipher, CIPHER)(ctx, actual, &written, 1, input, sizeof(input)) <= 0);
    ERR_clear_error();
    CHECK(CIPHER_OP(update, UPDATE)(ctx, actual, &written, sizeof(actual), input, sizeof(input)) > 0);
    CHECK(written == sizeof(input) && memcmp(actual, expected, written) == 0);
    CIPHER_OP(freectx, FREECTX)(ctx);
#undef CIPHER_OP
    EVP_CIPHER_free(cipher);
    EVP_CIPHER_CTX_free(sw);
    OSSL_PROVIDER_unquery_operation(kae, OSSL_OP_CIPHER, list);
}

static void test_provider_allocation(void)
{
    OSSL_LIB_CTX *ctx = OSSL_LIB_CTX_new();
    OSSL_PROVIDER *provider;

    CHECK(ctx != NULL);
    fail_provider_allocation("prov_nosva.c", 0);
    CHECK(OSSL_PROVIDER_load(ctx, "kae_provider") == NULL && allocation_file == NULL);
    ERR_clear_error();
    provider = OSSL_PROVIDER_load(ctx, "kae_provider");
    CHECK(provider != NULL);
    OSSL_PROVIDER_unload(provider);
    OSSL_LIB_CTX_free(ctx);
}

int main(void)
{
    OSSL_PROVIDER *software, *kae;

    CHECK(CRYPTO_set_mem_functions(test_malloc, test_realloc, test_free) == 1);
    software = OSSL_PROVIDER_load(NULL, "default");
    kae = OSSL_PROVIDER_load(NULL, "kae_provider");
    CHECK(software != NULL && kae != NULL);
    test_key_dispatch(kae, software, "RSA", NULL);
    test_key_dispatch(kae, software, "DH", "ffdhe2048");
    test_key_dispatch(kae, software, "SM2", "SM2");
    test_sm2_allocations(kae);
    test_packet_allocations();
    test_dh_allocations(kae);
    test_digest_dispatch(kae);
    test_cipher_dispatch(kae, "AES-256-CBC");
    test_cipher_dispatch(kae, "AES-256-OFB");
    test_provider_allocation();
    OSSL_PROVIDER_unload(kae);
    OSSL_PROVIDER_unload(software);
    puts("PASS Provider dispatch ownership and context allocation failures");
    return 0;
}
