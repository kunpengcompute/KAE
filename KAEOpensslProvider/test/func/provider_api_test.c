/*
 * Copyright 2026 Huawei Technologies Co., Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/core_names.h>
#include <openssl/dh.h>
#include <openssl/err.h>
#include <openssl/kdf.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>
#include <openssl/provider.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>

#define KAE "provider=kae_provider"
#define SOFTWARE "provider=default"
#define CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "Provider API test line %d failed: %s\n", __LINE__, #condition); \
        ERR_print_errors_fp(stderr); \
        exit(1); \
    } \
} while (0)

static EVP_PKEY *generate_key(const char *name, const char *group)
{
    EVP_PKEY_CTX *gen = EVP_PKEY_CTX_new_from_name(NULL, name, KAE);
    EVP_PKEY *key = NULL;

    CHECK(gen != NULL && EVP_PKEY_keygen_init(gen) > 0);
    CHECK(EVP_PKEY_CTX_settable_params(gen) != NULL);
    if (group != NULL)
        CHECK(EVP_PKEY_CTX_set_group_name(gen, group) > 0);
    else if (strcmp(name, "RSA") == 0)
        CHECK(EVP_PKEY_CTX_set_rsa_keygen_bits(gen, 2048) > 0);
    CHECK(EVP_PKEY_generate(gen, &key) > 0);
    EVP_PKEY_CTX_free(gen);
    return key;
}

static void test_key_management(const char *type, EVP_PKEY *key)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, key, KAE);
    EVP_PKEY_CTX *import = EVP_PKEY_CTX_new_from_name(NULL, type, KAE);
    EVP_PKEY *dup = EVP_PKEY_dup(key);
    EVP_PKEY *roundtrip = NULL;
    OSSL_PARAM *data = NULL;
    int bits = 0, strength = 0;
    OSSL_PARAM sizes[] = {
        OSSL_PARAM_int(OSSL_PKEY_PARAM_BITS, &bits),
        OSSL_PARAM_int(OSSL_PKEY_PARAM_SECURITY_BITS, &strength),
        OSSL_PARAM_END
    };

    CHECK(ctx != NULL && import != NULL && dup != NULL);
    CHECK(EVP_PKEY_gettable_params(key) != NULL);
    CHECK(EVP_PKEY_get_params(key, sizes) && bits == EVP_PKEY_get_bits(dup) && strength > 0);
    CHECK(EVP_PKEY_eq(key, dup) == 1);
    CHECK(EVP_PKEY_public_check(ctx) == 1 && EVP_PKEY_private_check(ctx) == 1);
    CHECK(EVP_PKEY_pairwise_check(ctx) == 1);
    CHECK(EVP_PKEY_todata(key, EVP_PKEY_KEYPAIR, &data) > 0);
    CHECK(EVP_PKEY_fromdata_settable(import, EVP_PKEY_KEYPAIR) != NULL);
    CHECK(EVP_PKEY_fromdata_init(import) > 0);
    CHECK(EVP_PKEY_fromdata(import, &roundtrip, EVP_PKEY_KEYPAIR, data) > 0);
    CHECK(EVP_PKEY_eq(key, roundtrip) == 1);
    OSSL_PARAM_free(data);
    EVP_PKEY_free(roundtrip);
    EVP_PKEY_free(dup);
    EVP_PKEY_CTX_free(import);
    EVP_PKEY_CTX_free(ctx);
}

static void test_rsa_signature(EVP_PKEY *key, const EVP_MD *md, int padding, int recover)
{
    EVP_PKEY_CTX *sign = EVP_PKEY_CTX_new_from_pkey(NULL, key, KAE);
    EVP_PKEY_CTX *verify = EVP_PKEY_CTX_new_from_pkey(NULL, key, SOFTWARE);
    EVP_PKEY_CTX *recover_ctx = NULL;
    unsigned char digest[512] = { 0 };
    unsigned char signature[512], recovered[512];
    size_t size = sizeof(signature), result_size = sizeof(recovered);
    size_t length = md ? (size_t)EVP_MD_get_size(md) :
        padding == RSA_NO_PADDING ? (size_t)EVP_PKEY_get_size(key) : 32;

    CHECK(sign != NULL && verify != NULL && length <= sizeof(digest));
    digest[length - 1] = 0x67;
    CHECK(EVP_PKEY_sign_init(sign) > 0 && EVP_PKEY_verify_init(verify) > 0);
    if (md != NULL) {
        CHECK(EVP_PKEY_CTX_set_signature_md(sign, md) > 0);
        CHECK(EVP_PKEY_CTX_set_signature_md(verify, md) > 0);
    }
    CHECK(EVP_PKEY_CTX_set_rsa_padding(sign, padding) > 0);
    CHECK(EVP_PKEY_CTX_set_rsa_padding(verify, padding) > 0);
    CHECK(EVP_PKEY_CTX_gettable_params(sign) != NULL);
    if (md != NULL) {
        char digest_name[64];
        OSSL_PARAM params[] = {
            OSSL_PARAM_utf8_string(OSSL_SIGNATURE_PARAM_DIGEST, digest_name, sizeof(digest_name)),
            OSSL_PARAM_END
        };
        CHECK(EVP_PKEY_CTX_get_params(sign, params) > 0 && EVP_MD_is_a(md, digest_name));
        CHECK(EVP_PKEY_sign(sign, signature, &size, digest, length - 1) <= 0);
        ERR_clear_error();
        size = sizeof(signature);
    }
    if (padding == RSA_PKCS1_PSS_PADDING) {
        CHECK(EVP_PKEY_CTX_set_rsa_pss_saltlen(sign, RSA_PSS_SALTLEN_DIGEST) > 0);
        CHECK(EVP_PKEY_CTX_set_rsa_pss_saltlen(verify, RSA_PSS_SALTLEN_DIGEST) > 0);
        CHECK(EVP_PKEY_CTX_set_rsa_mgf1_md(sign, EVP_sha384()) > 0);
        CHECK(EVP_PKEY_CTX_set_rsa_mgf1_md(verify, EVP_sha384()) > 0);
    }
    CHECK(EVP_PKEY_sign(sign, NULL, &size, digest, length) > 0 && size <= sizeof(signature));
    CHECK(EVP_PKEY_sign(sign, signature, &size, digest, length) > 0);
    CHECK(EVP_PKEY_verify(verify, signature, size, digest, length) == 1);

    EVP_PKEY_CTX_free(verify);
    verify = EVP_PKEY_CTX_new_from_pkey(NULL, key, KAE);
    CHECK(verify != NULL && EVP_PKEY_verify_init(verify) > 0);
    if (md != NULL)
        CHECK(EVP_PKEY_CTX_set_signature_md(verify, md) > 0);
    CHECK(EVP_PKEY_CTX_set_rsa_padding(verify, padding) > 0);
    if (padding == RSA_PKCS1_PSS_PADDING) {
        CHECK(EVP_PKEY_CTX_set_rsa_pss_saltlen(verify, RSA_PSS_SALTLEN_DIGEST) > 0);
        CHECK(EVP_PKEY_CTX_set_rsa_mgf1_md(verify, EVP_sha384()) > 0);
        CHECK(EVP_PKEY_verify(verify, signature, size, digest, length - 1) <= 0);
        ERR_clear_error();
    }
    CHECK(EVP_PKEY_verify(verify, signature, size, digest, length) == 1);
    digest[length - 1] ^= 1;
    CHECK(EVP_PKEY_verify(verify, signature, size, digest, length) <= 0);
    digest[length - 1] ^= 1;
    ERR_clear_error();
    if (recover) {
        recover_ctx = EVP_PKEY_CTX_new_from_pkey(NULL, key, KAE);
        CHECK(recover_ctx != NULL && EVP_PKEY_verify_recover_init(recover_ctx) > 0);
        if (md != NULL)
            CHECK(EVP_PKEY_CTX_set_signature_md(recover_ctx, md) > 0);
        CHECK(EVP_PKEY_CTX_set_rsa_padding(recover_ctx, padding) > 0);
        CHECK(EVP_PKEY_verify_recover(recover_ctx, NULL, &result_size, signature, size) > 0);
        CHECK(result_size <= sizeof(recovered));
        CHECK(EVP_PKEY_verify_recover(recover_ctx, recovered, &result_size, signature, size) > 0);
        CHECK(result_size == length && memcmp(digest, recovered, length) == 0);
    }
    EVP_PKEY_CTX_free(recover_ctx);
    EVP_PKEY_CTX_free(verify);
    EVP_PKEY_CTX_free(sign);
}

static void test_rsa_signatures(EVP_PKEY *key)
{
    const EVP_MD *digests[] = { EVP_md5_sha1(), EVP_sha1(), EVP_sha224(), EVP_sha256(),
        EVP_sha384(), EVP_sha512(), EVP_sha512_224(), EVP_sha512_256(), EVP_sha3_224(),
        EVP_sha3_256(), EVP_sha3_384(), EVP_sha3_512() };

    for (size_t i = 0; i < sizeof(digests) / sizeof(digests[0]); i++)
        test_rsa_signature(key, digests[i], RSA_PKCS1_PADDING, 1);
    test_rsa_signature(key, NULL, RSA_PKCS1_PADDING, 1);
    test_rsa_signature(key, NULL, RSA_NO_PADDING, 1);
    test_rsa_signature(key, EVP_sha256(), RSA_X931_PADDING, 1);
    test_rsa_signature(key, EVP_sha256(), RSA_PKCS1_PSS_PADDING, 0);
    puts("PASS Provider RSA signature padding and recovery");
}

static void test_rsa_key_forms(EVP_PKEY *key)
{
    EVP_PKEY_CTX *gen = EVP_PKEY_CTX_new_from_name(NULL, "RSA", KAE);
    EVP_PKEY_CTX *import = EVP_PKEY_CTX_new_from_name(NULL, "RSA", KAE);
    EVP_PKEY *multiprime = NULL, *noncrt = NULL;
    OSSL_PARAM_BLD *builder = OSSL_PARAM_BLD_new();
    OSSL_PARAM *params;
    BIGNUM *n = NULL, *e = NULL, *d = NULL, *third = NULL;

    CHECK(gen != NULL && import != NULL && builder != NULL);
    CHECK(EVP_PKEY_keygen_init(gen) > 0 && EVP_PKEY_CTX_set_rsa_keygen_bits(gen, 2048) > 0);
    CHECK(EVP_PKEY_CTX_set_rsa_keygen_primes(gen, 3) > 0 && EVP_PKEY_generate(gen, &multiprime) > 0);
    CHECK(EVP_PKEY_get_bn_param(multiprime, OSSL_PKEY_PARAM_RSA_FACTOR3, &third) && !BN_is_zero(third));
    CHECK(EVP_PKEY_get_bn_param(key, OSSL_PKEY_PARAM_RSA_N, &n));
    CHECK(EVP_PKEY_get_bn_param(key, OSSL_PKEY_PARAM_RSA_E, &e));
    CHECK(EVP_PKEY_get_bn_param(key, OSSL_PKEY_PARAM_RSA_D, &d));
    CHECK(OSSL_PARAM_BLD_push_BN(builder, OSSL_PKEY_PARAM_RSA_N, n));
    CHECK(OSSL_PARAM_BLD_push_BN(builder, OSSL_PKEY_PARAM_RSA_E, e));
    CHECK(OSSL_PARAM_BLD_push_BN(builder, OSSL_PKEY_PARAM_RSA_D, d));
    params = OSSL_PARAM_BLD_to_param(builder);
    CHECK(params != NULL && EVP_PKEY_fromdata_init(import) > 0);
    CHECK(EVP_PKEY_fromdata(import, &noncrt, EVP_PKEY_KEYPAIR, params) > 0);
    CHECK(EVP_PKEY_eq(key, noncrt) == 1);
    test_rsa_signature(noncrt, EVP_sha256(), RSA_PKCS1_PADDING, 0);
    OSSL_PARAM_free(params);
    OSSL_PARAM_BLD_free(builder);
    BN_clear_free(third);
    BN_clear_free(d);
    BN_free(e);
    BN_free(n);
    EVP_PKEY_free(noncrt);
    EVP_PKEY_free(multiprime);
    EVP_PKEY_CTX_free(import);
    EVP_PKEY_CTX_free(gen);
}

static void test_sm2_signature_parameters(EVP_PKEY *key)
{
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    EVP_PKEY_CTX *pctx = NULL;
    char digest[16];
    size_t size = 0;
    unsigned char identifier[64];
    const unsigned char *read = identifier;
    X509_ALGOR *algorithm;
    const ASN1_OBJECT *oid;
    OSSL_PARAM params[] = {
        OSSL_PARAM_utf8_string(OSSL_SIGNATURE_PARAM_DIGEST, digest, sizeof(digest)),
        OSSL_PARAM_size_t(OSSL_SIGNATURE_PARAM_DIGEST_SIZE, &size),
        OSSL_PARAM_octet_string(OSSL_SIGNATURE_PARAM_ALGORITHM_ID, identifier, sizeof(identifier)),
        OSSL_PARAM_END
    };
    OSSL_PARAM digest_params[] = {
        OSSL_PARAM_utf8_string(OSSL_SIGNATURE_PARAM_DIGEST, "SM3", 0),
        OSSL_PARAM_size_t(OSSL_SIGNATURE_PARAM_DIGEST_SIZE, &size),
        OSSL_PARAM_END
    };

    CHECK(ctx != NULL && EVP_DigestSignInit_ex(ctx, &pctx, "SM3", NULL, KAE, key, NULL) > 0);
    CHECK(pctx != NULL && EVP_PKEY_CTX_gettable_params(pctx) != NULL);
    CHECK(EVP_PKEY_CTX_settable_params(pctx) != NULL && EVP_PKEY_CTX_get_params(pctx, params));
    CHECK(strcmp(digest, "SM3") == 0 && size == 32);
    algorithm = d2i_X509_ALGOR(NULL, &read, (long)params[2].return_size);
    CHECK(algorithm != NULL);
    X509_ALGOR_get0(&oid, NULL, NULL, algorithm);
    CHECK(OBJ_obj2nid(oid) == NID_SM2_with_SM3);
    CHECK(EVP_PKEY_CTX_set_params(pctx, digest_params) > 0);
    size = 31;
    CHECK(EVP_PKEY_CTX_set_params(pctx, digest_params) <= 0);
    ERR_clear_error();
    CHECK(EVP_DigestSignUpdate(ctx, "SM2 stream", sizeof("SM2 stream")) > 0);
    CHECK(EVP_PKEY_CTX_set1_id(pctx, "new-id", sizeof("new-id") - 1) <= 0);
    ERR_clear_error();
    X509_ALGOR_free(algorithm);
    EVP_MD_CTX_free(ctx);
}

static void test_sm2_cipher_digests(EVP_PKEY *key)
{
    const char *digests[] = { "SHA1", "SHA224", "SHA256", "SHA384", "SHA512" };
    const unsigned char plain[] = "KAE SM2 digest interoperability";

    for (size_t i = 0; i < sizeof(digests) / sizeof(digests[0]); i++) {
        unsigned char ciphertext[512], output[sizeof(plain)];
        size_t cipher_len = sizeof(ciphertext), output_len = sizeof(output);
        char name[32];
        EVP_PKEY_CTX *enc = EVP_PKEY_CTX_new_from_pkey(NULL, key, KAE);
        EVP_PKEY_CTX *dec = EVP_PKEY_CTX_new_from_pkey(NULL, key, SOFTWARE);
        OSSL_PARAM params[] = {
            OSSL_PARAM_utf8_string(OSSL_ASYM_CIPHER_PARAM_DIGEST, (char *)digests[i], 0),
            OSSL_PARAM_END
        };
        OSSL_PARAM returned[] = {
            OSSL_PARAM_utf8_string(OSSL_ASYM_CIPHER_PARAM_DIGEST, name, sizeof(name)),
            OSSL_PARAM_END
        };

        CHECK(enc != NULL && dec != NULL);
        CHECK(EVP_PKEY_encrypt_init_ex(enc, params) > 0);
        CHECK(EVP_PKEY_decrypt_init_ex(dec, params) > 0);
        CHECK(EVP_PKEY_CTX_gettable_params(enc) != NULL && EVP_PKEY_CTX_get_params(enc, returned));
        CHECK(EVP_PKEY_encrypt(enc, ciphertext, &cipher_len, plain, sizeof(plain)) > 0);
        CHECK(EVP_PKEY_decrypt(dec, output, &output_len, ciphertext, cipher_len) > 0);
        CHECK(output_len == sizeof(plain) && memcmp(output, plain, sizeof(plain)) == 0);
        EVP_PKEY_CTX_free(enc);
        EVP_PKEY_CTX_free(dec);
    }
    puts("PASS Provider SM2 digest parameters");
}

static void test_rsa_tls_decryption(EVP_PKEY *key)
{
    EVP_PKEY_CTX *enc = EVP_PKEY_CTX_new_from_pkey(NULL, key, SOFTWARE);
    EVP_PKEY_CTX *dec = EVP_PKEY_CTX_new_from_pkey(NULL, key, KAE);
    unsigned int version = 0x0303;
    OSSL_PARAM parameters[] = {
        OSSL_PARAM_uint(OSSL_ASYM_CIPHER_PARAM_TLS_CLIENT_VERSION, &version),
        OSSL_PARAM_uint(OSSL_ASYM_CIPHER_PARAM_TLS_NEGOTIATED_VERSION, &version),
        OSSL_PARAM_END
    };
    unsigned char secret[48] = { 0x03, 0x03, 0x41, 0x9c };
    unsigned char ciphertext[512], recovered[512];
    size_t cipher_len = sizeof(ciphertext), result_len = sizeof(recovered);

    CHECK(enc != NULL && dec != NULL);
    CHECK(EVP_PKEY_encrypt_init(enc) > 0);
    CHECK(EVP_PKEY_CTX_set_rsa_padding(enc, RSA_PKCS1_PADDING) > 0);
    CHECK(EVP_PKEY_encrypt(enc, ciphertext, &cipher_len, secret, sizeof(secret)) > 0);
    CHECK(EVP_PKEY_decrypt_init(dec) > 0);
    CHECK(EVP_PKEY_CTX_set_rsa_padding(dec, RSA_PKCS1_WITH_TLS_PADDING) > 0);
    CHECK(EVP_PKEY_CTX_set_params(dec, parameters) > 0);
    CHECK(EVP_PKEY_CTX_settable_params(dec) != NULL && EVP_PKEY_CTX_gettable_params(dec) != NULL);
    char name[32];
    OSSL_PARAM padding[] = {
        OSSL_PARAM_utf8_string(OSSL_ASYM_CIPHER_PARAM_PAD_MODE, name, sizeof(name)), OSSL_PARAM_END
    };
    CHECK(EVP_PKEY_CTX_get_params(enc, padding) > 0 && strcmp(name, "pkcs1") == 0);
    CHECK(EVP_PKEY_decrypt(dec, recovered, &result_len, ciphertext, cipher_len) > 0);
    CHECK(result_len == sizeof(secret) && memcmp(recovered, secret, sizeof(secret)) == 0);
    OPENSSL_cleanse(secret, sizeof(secret));
    OPENSSL_cleanse(recovered, sizeof(recovered));
    EVP_PKEY_CTX_free(dec);
    EVP_PKEY_CTX_free(enc);
}

static void test_dh_kdf(EVP_PKEY *key)
{
    EVP_PKEY *peer = generate_key("DH", "ffdhe2048");
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, key, KAE);
    EVP_PKEY_CTX *reference = EVP_PKEY_CTX_new_from_pkey(NULL, peer, SOFTWARE);
    EVP_PKEY_CTX *copy;
    unsigned char ukm[] = { 1, 2, 3, 4 };
    unsigned char one[32], two[32];
    size_t outlen = sizeof(one), len1 = sizeof(one), len2 = sizeof(two);
    char name[32];
    OSSL_PARAM parameters[] = {
        OSSL_PARAM_utf8_string(OSSL_EXCHANGE_PARAM_KDF_TYPE, "X942KDF-ASN1", sizeof("X942KDF-ASN1")),
        OSSL_PARAM_utf8_string(OSSL_EXCHANGE_PARAM_KDF_DIGEST, "SHA256", sizeof("SHA256")),
        OSSL_PARAM_utf8_string(OSSL_KDF_PARAM_CEK_ALG, "AES-256-WRAP", sizeof("AES-256-WRAP")),
        OSSL_PARAM_size_t(OSSL_EXCHANGE_PARAM_KDF_OUTLEN, &outlen),
        OSSL_PARAM_octet_string(OSSL_EXCHANGE_PARAM_KDF_UKM, ukm, sizeof(ukm)),
        OSSL_PARAM_END
    };
    OSSL_PARAM returned[] = {
        OSSL_PARAM_utf8_string(OSSL_EXCHANGE_PARAM_KDF_TYPE, name, sizeof(name)), OSSL_PARAM_END
    };

    CHECK(ctx != NULL && reference != NULL);
    CHECK(EVP_PKEY_derive_init(ctx) > 0 && EVP_PKEY_derive_init(reference) > 0);
    CHECK(EVP_PKEY_CTX_settable_params(ctx) != NULL && EVP_PKEY_CTX_gettable_params(ctx) != NULL);
    CHECK(EVP_PKEY_CTX_set_params(ctx, parameters) > 0);
    CHECK(EVP_PKEY_CTX_set_params(reference, parameters) > 0);
    CHECK(EVP_PKEY_CTX_get_params(ctx, returned) > 0 && strcmp(name, "X942KDF-ASN1") == 0);
    CHECK(EVP_PKEY_derive_set_peer(ctx, peer) > 0 && EVP_PKEY_derive_set_peer(reference, key) > 0);
    copy = EVP_PKEY_CTX_dup(ctx);
    CHECK(copy != NULL);
    CHECK(EVP_PKEY_derive(copy, one, &len1) > 0 && EVP_PKEY_derive(reference, two, &len2) > 0);
    CHECK(len1 == sizeof(one) && len2 == sizeof(two) && memcmp(one, two, sizeof(one)) == 0);
    EVP_PKEY_CTX_free(copy);
    EVP_PKEY_CTX_free(reference);
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(peer);
}

static void test_cipher_parameters(void)
{
    EVP_CIPHER *cipher = EVP_CIPHER_fetch(NULL, "AES-256-CBC", KAE);
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    unsigned char key[32] = { 0x11 }, input[32] = { 0x99 }, output[48];
    unsigned char iv[16] = { 0x42 }, returned_iv[16];
    unsigned char *next_iv = NULL;
    unsigned int padding = 0, mode = 0, num = 0;
    int custom_iv = 0;
    size_t keylen = sizeof(key), ivlen = sizeof(iv), block = 0;
    const char *size_names[] = { OSSL_CIPHER_PARAM_KEYLEN, OSSL_CIPHER_PARAM_IVLEN, OSSL_CIPHER_PARAM_BLOCK_SIZE };
    const char *number_names[] = { OSSL_CIPHER_PARAM_KEYLEN, OSSL_CIPHER_PARAM_IVLEN,
        OSSL_CIPHER_PARAM_PADDING, OSSL_CIPHER_PARAM_NUM };
    const char *iv_names[] = { OSSL_CIPHER_PARAM_IV, OSSL_CIPHER_PARAM_UPDATED_IV };
    OSSL_PARAM definition[] = {
        OSSL_PARAM_uint(OSSL_CIPHER_PARAM_MODE, &mode),
        OSSL_PARAM_int(OSSL_CIPHER_PARAM_CUSTOM_IV, &custom_iv),
        OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_KEYLEN, &keylen),
        OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_IVLEN, &ivlen),
        OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_BLOCK_SIZE, &block),
        OSSL_PARAM_END
    };
    OSSL_PARAM args[] = {
        OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_KEYLEN, &keylen),
        OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_IVLEN, &ivlen),
        OSSL_PARAM_uint(OSSL_CIPHER_PARAM_PADDING, &padding),
        OSSL_PARAM_END
    };
    OSSL_PARAM returned[] = {
        OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_KEYLEN, &keylen),
        OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_IVLEN, &ivlen),
        OSSL_PARAM_uint(OSSL_CIPHER_PARAM_PADDING, &padding),
        OSSL_PARAM_uint(OSSL_CIPHER_PARAM_NUM, &num),
        OSSL_PARAM_octet_string(OSSL_CIPHER_PARAM_IV, returned_iv, sizeof(returned_iv)),
        OSSL_PARAM_octet_ptr(OSSL_CIPHER_PARAM_UPDATED_IV, &next_iv, sizeof(returned_iv)),
        OSSL_PARAM_END
    };

    CHECK(cipher != NULL && ctx != NULL);
    CHECK(EVP_CIPHER_get_params(cipher, definition) > 0);
    CHECK(mode == EVP_CIPH_CBC_MODE && keylen == sizeof(key) && ivlen == sizeof(iv) && block == 16);
    CHECK(EVP_EncryptInit_ex2(ctx, cipher, key, iv, args) > 0);
    CHECK(EVP_CIPHER_CTX_get_params(ctx, returned) > 0);
    CHECK(next_iv != NULL && memcmp(returned_iv, iv, sizeof(iv)) == 0);
    CHECK(EVP_Cipher(ctx, output, input, sizeof(input)) == sizeof(input));
    CHECK(EVP_CIPHER_CTX_get_params(ctx, returned) > 0);
    CHECK(memcmp(next_iv, output + sizeof(input) - sizeof(iv), sizeof(iv)) == 0);
    keylen--;
    CHECK(EVP_CIPHER_CTX_set_params(ctx, args) <= 0);
    keylen++;
    ivlen--;
    CHECK(EVP_CIPHER_CTX_set_params(ctx, args) <= 0);
    ERR_clear_error();
    for (size_t i = 0; i < sizeof(size_names) / sizeof(size_names[0]); i++) {
        char text[16];
        OSSL_PARAM invalid[] = { OSSL_PARAM_utf8_string(size_names[i], text, sizeof(text)), OSSL_PARAM_END };
        CHECK(EVP_CIPHER_get_params(cipher, invalid) <= 0);
        ERR_clear_error();
    }
    for (size_t i = 0; i < sizeof(number_names) / sizeof(number_names[0]); i++) {
        char text[] = "invalid number";
        OSSL_PARAM invalid[] = { OSSL_PARAM_utf8_string(number_names[i], text, sizeof(text)), OSSL_PARAM_END };
        CHECK(EVP_CIPHER_CTX_get_params(ctx, invalid) <= 0);
        ERR_clear_error();
        if (i < 3) {
            CHECK(EVP_CIPHER_CTX_set_params(ctx, invalid) <= 0);
            ERR_clear_error();
        }
    }
    for (size_t i = 0; i < sizeof(iv_names) / sizeof(iv_names[0]); i++) {
        unsigned char result[16] = { 0 };
        OSSL_PARAM pr[] = { OSSL_PARAM_octet_string(iv_names[i], result, sizeof(result)), OSSL_PARAM_END };
        CHECK(EVP_CIPHER_CTX_get_params(ctx, pr) > 0);
        CHECK(pr[0].return_size == sizeof(result));
        pr[0] = OSSL_PARAM_construct_octet_string(iv_names[i], result, 1);
        CHECK(EVP_CIPHER_CTX_get_params(ctx, pr) <= 0);
        ERR_clear_error();
    }
    int length;
    CHECK(EVP_Cipher(ctx, output, input, 0) == 0);
    CHECK(EVP_EncryptUpdate(ctx, output, &length, input, 1) > 0 && length == 0);
    CHECK(EVP_EncryptFinal_ex(ctx, output, &length) <= 0);
    ERR_clear_error();
    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(cipher);
}

static void test_digest_parameters(void)
{
    const char *names[] = { OSSL_DIGEST_PARAM_BLOCK_SIZE, OSSL_DIGEST_PARAM_SIZE,
        OSSL_DIGEST_PARAM_XOF, OSSL_DIGEST_PARAM_ALGID_ABSENT };
    EVP_MD *md = EVP_MD_fetch(NULL, "SM3", KAE);
    size_t block = 0, size = 0;
    int xof = 1, absent = 1;
    OSSL_PARAM correct[] = {
        OSSL_PARAM_size_t(OSSL_DIGEST_PARAM_BLOCK_SIZE, &block), OSSL_PARAM_size_t(OSSL_DIGEST_PARAM_SIZE, &size),
        OSSL_PARAM_int(OSSL_DIGEST_PARAM_XOF, &xof), OSSL_PARAM_int(OSSL_DIGEST_PARAM_ALGID_ABSENT, &absent),
        OSSL_PARAM_END
    };

    CHECK(md != NULL && EVP_MD_gettable_params(md) != NULL);
    CHECK(EVP_MD_get_params(md, correct) > 0 && block == 64 && size == 32 && xof == 0 && absent == 0);
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        char text[16];
        OSSL_PARAM invalid[] = { OSSL_PARAM_utf8_string(names[i], text, sizeof(text)), OSSL_PARAM_END };
        CHECK(EVP_MD_get_params(md, invalid) <= 0);
        ERR_clear_error();
    }
    EVP_MD_free(md);
}

int main(void)
{
    OSSL_PROVIDER *software = OSSL_PROVIDER_load(NULL, "default");
    OSSL_PROVIDER *kae = OSSL_PROVIDER_load(NULL, "kae_provider");
    EVP_PKEY *rsa, *sm2, *dh;

    CHECK(software != NULL && kae != NULL);
    rsa = generate_key("RSA", NULL);
    sm2 = generate_key("SM2", "SM2");
    dh = generate_key("DH", "ffdhe2048");
    test_key_management("RSA", rsa);
    test_key_management("SM2", sm2);
    test_key_management("DH", dh);
    puts("PASS Provider RSA, SM2 and DH key management");
    test_rsa_signatures(rsa);
    test_rsa_key_forms(rsa);
    test_rsa_tls_decryption(rsa);
    test_sm2_signature_parameters(sm2);
    test_sm2_cipher_digests(sm2);
    test_dh_kdf(dh);
    test_cipher_parameters();
    test_digest_parameters();
    puts("PASS Provider TLS RSA decryption, DH KDF and cipher parameters");
    EVP_PKEY_free(dh);
    EVP_PKEY_free(sm2);
    EVP_PKEY_free(rsa);
    OSSL_PROVIDER_unload(kae);
    OSSL_PROVIDER_unload(software);
    return 0;
}
