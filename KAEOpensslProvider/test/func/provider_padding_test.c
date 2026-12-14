/*
 * Copyright 2026 Huawei Technologies Co., Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */
#define OPENSSL_SUPPRESS_DEPRECATED
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/err.h>
#include <openssl/rsa.h>
#include <openssl/provider.h>
#include "hpre_rsa.h"
#include "hpre_rsa_utils.h"

#define CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "RSA padding test line %d failed: %s\n", __LINE__, #condition); \
        ERR_print_errors_fp(stderr); \
        exit(1); \
    } \
} while (0)

int KAE_RSA_sign_ASN1_OCTET_STRING(int type, const unsigned char *m, unsigned int m_len,
    unsigned char *sigret, unsigned int *siglen, RSA *rsa);
int KAE_RSA_verify(int type, const unsigned char *m, unsigned int m_len, unsigned char *rm,
    size_t *prm_len, const unsigned char *sigbuf, size_t siglen, RSA *rsa);

static void test_padding_helpers(void)
{
    const struct {
        int operation;
        int reverse;
        int padding;
    } cases[] = {
        { PUB_ENC, PRI_DEC, RSA_PKCS1_PADDING }, { PUB_ENC, PRI_DEC, RSA_PKCS1_OAEP_PADDING },
        { PUB_ENC, PRI_DEC, RSA_NO_PADDING }, { PRI_ENC, PUB_DEC, RSA_PKCS1_PADDING },
        { PRI_ENC, PUB_DEC, RSA_X931_PADDING }, { PRI_ENC, PUB_DEC, RSA_NO_PADDING }
    };
    unsigned char input[256] = { 0 }, encoded[256], decoded[256];

    input[3] = 0x72;
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        int len = cases[i].padding == RSA_NO_PADDING ? sizeof(input) : 32;
        CHECK(hpre_rsa_padding(len, input, encoded, sizeof(encoded), cases[i].padding, cases[i].operation) > 0);
        CHECK(check_rsa_padding(decoded, sizeof(decoded), encoded, sizeof(encoded),
             cases[i].padding, cases[i].reverse) == len);
        CHECK(memcmp(decoded, input, (size_t)len) == 0);
    }
    CHECK(hpre_rsa_padding(32, input, encoded, 8, RSA_PKCS1_PADDING, PUB_ENC) == 0);
    CHECK(hpre_rsa_padding(32, input, encoded, 8, RSA_PKCS1_PADDING, PRI_ENC) == 0);
    CHECK(hpre_rsa_padding(32, input, encoded, sizeof(encoded), RSA_X931_PADDING, PUB_ENC) == 0);
    CHECK(hpre_rsa_padding(32, input, encoded, sizeof(encoded), RSA_PKCS1_OAEP_PADDING, PRI_ENC) == 0);
    CHECK(hpre_rsa_padding(32, input, encoded, sizeof(encoded), RSA_PKCS1_PADDING, PRI_DEC) == 0);
    CHECK(check_rsa_padding(decoded, sizeof(decoded), encoded, sizeof(encoded), RSA_X931_PADDING, PRI_DEC) == 0);
    CHECK(check_rsa_padding(decoded, sizeof(decoded), encoded, sizeof(encoded), RSA_PKCS1_OAEP_PADDING, PUB_DEC) == 0);
    CHECK(check_rsa_padding(decoded, sizeof(decoded), encoded, sizeof(encoded), RSA_PKCS1_PADDING, PUB_ENC) == 0);
    ERR_clear_error();
}

static void test_bignum_checks(void)
{
    BIGNUM *modulus = BN_new(), *exponent = BN_new();
    BIGNUM *complement = BN_new(), *value = BN_new(), *selected = NULL;

    CHECK(modulus != NULL && exponent != NULL && complement != NULL && value != NULL);
    CHECK(BN_set_word(modulus, 101) && BN_set_word(exponent, 17));
    CHECK(check_pubkey_param(modulus, exponent) > 0);
    CHECK(check_pubkey_param(exponent, modulus) == 0);
    CHECK(BN_set_bit(modulus, OPENSSL_RSA_MAX_MODULUS_BITS));
    CHECK(check_pubkey_param(modulus, exponent) == 0);
    CHECK(BN_set_word(modulus, 101) && BN_set_word(value, 50));
    CHECK(hpre_get_prienc_res(RSA_X931_PADDING, complement, modulus, value, &selected) > 0);
    CHECK(selected == value);
    CHECK(BN_set_word(value, 51));
    CHECK(hpre_get_prienc_res(RSA_X931_PADDING, complement, modulus, value, &selected) > 0);
    CHECK(selected == complement && BN_get_word(complement) == 50);
    BN_free(value);
    BN_free(complement);
    BN_free(exponent);
    BN_free(modulus);
    ERR_clear_error();
}

static void test_octet_signature(void)
{
    const unsigned char digest[16] = { 0x10, 0x20, 0x30 };
    unsigned char signature[256], decoded[256];
    unsigned int sigsize = sizeof(signature);
    size_t length = sizeof(decoded);
    RSA *rsa = RSA_new();
    BIGNUM *e = BN_new();

    CHECK(rsa != NULL && e != NULL && BN_set_word(e, RSA_F4));
    CHECK(RSA_generate_key_ex(rsa, 2048, e, NULL) > 0);
    CHECK(KAE_RSA_sign_ASN1_OCTET_STRING(NID_mdc2, digest, sizeof(digest), signature, &sigsize, rsa) > 0);
    CHECK(sigsize == sizeof(signature));
    CHECK(KAE_RSA_verify(NID_mdc2, NULL, 0, decoded, &length, signature, sigsize, rsa) == 1);
    CHECK(length == sizeof(digest) && memcmp(decoded, digest, length) == 0);
    CHECK(KAE_RSA_verify(NID_mdc2, digest, sizeof(digest), NULL, NULL, signature, sigsize, rsa) == 1);
    RSA_free(rsa);
    BN_free(e);
}

int main(void)
{
    OSSL_PROVIDER *def = OSSL_PROVIDER_load(NULL, "default");
    OSSL_PROVIDER *kae = OSSL_PROVIDER_load(NULL, "kae_provider");
    CHECK(def != NULL && kae != NULL);
    test_padding_helpers();
    test_bignum_checks();
    test_octet_signature();
    OSSL_PROVIDER_unload(kae);
    OSSL_PROVIDER_unload(def);
    puts("PASS Provider RSA padding helpers and legacy octet signature");
    return 0;
}
