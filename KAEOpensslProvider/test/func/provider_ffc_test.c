/*
 * Copyright 2026 Huawei Technologies Co., Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/dh.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include "prov_ffc.h"

#define CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "FFC test line %d failed: %s\n", __LINE__, #condition); \
        ERR_print_errors_fp(stderr); \
        exit(1); \
    } \
} while (0)

static void check_domain(const FFC_PARAMS *params, int modulus_bits, int subgroup_bits)
{
    const BIGNUM *p, *q, *g;
    BN_CTX *ctx = BN_CTX_new();
    BIGNUM *result = BN_new();

    ossl_ffc_params_get0_pqg(params, &p, &q, &g);
    CHECK(ctx != NULL && result != NULL && p != NULL && q != NULL && g != NULL);
    CHECK(BN_num_bits(p) == modulus_bits && BN_num_bits(q) == subgroup_bits);
    CHECK(BN_cmp(g, BN_value_one()) > 0 && BN_cmp(g, p) < 0);
    CHECK(BN_mod_exp(result, g, q, p, ctx) && BN_is_one(result));
    BN_free(result);
    BN_CTX_free(ctx);
}

static void test_named_parameters(void)
{
    static const struct {
        int nid;
        int bits;
        int security;
    } groups[] = {
        { NID_ffdhe2048, 2048, 112 }, { NID_ffdhe3072, 3072, 128 },
        { NID_ffdhe4096, 4096, 152 }, { NID_modp_1536, 1536, 0 },
        { NID_modp_2048, 2048, 112 }, { NID_modp_3072, 3072, 128 },
        { NID_modp_4096, 4096, 152 }
    };
    unsigned char seed[] = { 0x01, 0x02, 0x03, 0x04 };
    FFC_PARAMS params, copy;

    ossl_ffc_params_init(&params);
    ossl_ffc_params_init(&copy);
    for (size_t i = 0; i < sizeof(groups) / sizeof(groups[0]); i++) {
        const DH_NAMED_GROUP *group = ossl_ffc_uid_to_dh_named_group(groups[i].nid);
        CHECK(group != NULL && ossl_ffc_named_group_get_uid(group) == groups[i].nid);
        CHECK(ossl_ffc_named_group_set(&params, group));
        CHECK(BN_num_bits(params.p) == groups[i].bits);
        if (groups[i].security != 0)
            CHECK(ossl_ifc_ffc_compute_security_bits(groups[i].bits) == groups[i].security);
    }
    CHECK(ossl_ffc_uid_to_dh_named_group(NID_undef) == NULL);
    CHECK(ossl_ffc_named_group_get_uid(NULL) == NID_undef);
    CHECK(ossl_ifc_ffc_compute_security_bits(7) == 0);
    CHECK(ossl_ifc_ffc_compute_security_bits(6144) == 176);
    CHECK(ossl_ifc_ffc_compute_security_bits(7680) == 192);
    CHECK(ossl_ifc_ffc_compute_security_bits(8192) == 200);
    CHECK(ossl_ifc_ffc_compute_security_bits(15360) == 256);
    CHECK(ossl_ifc_ffc_compute_security_bits(8600) >= 200);

    CHECK(ossl_ffc_params_set_seed(&params, seed, sizeof(seed)));
    CHECK(ossl_ffc_params_set_seed(&params, params.seed, params.seedlen));
    ossl_ffc_params_set_gindex(&params, 3);
    ossl_ffc_params_set_pcounter(&params, 17);
    ossl_ffc_params_set_h(&params, 7);
    CHECK(ossl_ffc_params_copy(&copy, &params) && ossl_ffc_params_cmp(&copy, &params, 0));
    CHECK(copy.seed != params.seed && memcmp(copy.seed, seed, sizeof(seed)) == 0);
    CHECK(copy.gindex == 3 && copy.pcounter == 17 && copy.h == 7);
    CHECK(ossl_ffc_params_set_seed(&copy, NULL, 0) && copy.seedlen == 0);
    ossl_ffc_params_cleanup(&copy);
    ossl_ffc_params_cleanup(&params);
}

static void test_legacy_generation(void)
{
    FFC_PARAMS params, copy;
    int status;

    ossl_ffc_params_init(&params);
    ossl_ffc_params_init(&copy);
    CHECK(ossl_ffc_params_FIPS186_2_generate(NULL, &params, FFC_PARAM_TYPE_DSA,
                                           1024, 0, &status, NULL));
    check_domain(&params, 1024, 160);
    CHECK(params.pcounter >= 0 && params.seedlen == 20);
    CHECK(ossl_ffc_params_copy(&copy, &params));
    CHECK(ossl_ffc_params_FIPS186_2_gen_verify(NULL, &copy, FFC_PARAM_MODE_VERIFY,
        FFC_PARAM_TYPE_DSA, 1024, 160, &status, NULL) == FFC_PARAM_RET_STATUS_UNVERIFIABLE_G);
    CHECK(BN_one(copy.g));
    CHECK(!ossl_ffc_params_FIPS186_2_gen_verify(NULL, &copy, FFC_PARAM_MODE_VERIFY,
         FFC_PARAM_TYPE_DSA, 1024, 160, &status, NULL));
    CHECK((status & FFC_ERROR_NOT_SUITABLE_GENERATOR) != 0);
    CHECK(ossl_ffc_params_copy(&copy, &params));
    ossl_ffc_params_set_pcounter(&copy, 4096);
    CHECK(!ossl_ffc_params_FIPS186_2_gen_verify(NULL, &copy, FFC_PARAM_MODE_VERIFY,
         FFC_PARAM_TYPE_DSA, 1024, 160, &status, NULL));
    CHECK(status == FFC_CHECK_INVALID_COUNTER);
    CHECK(ossl_ffc_params_set_seed(&copy, NULL, 0));
    CHECK(!ossl_ffc_params_FIPS186_2_gen_verify(NULL, &copy, FFC_PARAM_MODE_VERIFY,
         FFC_PARAM_TYPE_DSA, 1024, 160, &status, NULL));
    CHECK(status == FFC_CHECK_MISSING_SEED_OR_COUNTER);
    CHECK(ossl_ffc_params_copy(&copy, &params));
    CHECK(BN_sub(copy.g, copy.p, BN_value_one()));
    CHECK(!ossl_ffc_params_FIPS186_2_gen_verify(NULL, &copy, FFC_PARAM_MODE_VERIFY,
         FFC_PARAM_TYPE_DSA, 1024, 160, &status, NULL));
    CHECK(status == FFC_ERROR_NOT_SUITABLE_GENERATOR);
    CHECK(ossl_ffc_params_copy(&copy, &params));
    CHECK(BN_add_word(copy.p, 2));
    CHECK(!ossl_ffc_params_FIPS186_2_gen_verify(NULL, &copy, FFC_PARAM_MODE_VERIFY,
         FFC_PARAM_TYPE_DSA, 1024, 160, &status, NULL));
    CHECK(status == FFC_CHECK_P_MISMATCH);
    CHECK(ossl_ffc_params_copy(&copy, &params));
    ossl_ffc_params_enable_flags(&copy, FFC_PARAM_FLAG_VALIDATE_G, 0);
    CHECK(ossl_ffc_params_FIPS186_2_gen_verify(NULL, &copy, FFC_PARAM_MODE_VERIFY,
        FFC_PARAM_TYPE_DSA, 1024, 160, &status, NULL) == FFC_PARAM_RET_STATUS_SUCCESS);
    ossl_ffc_params_enable_flags(&copy, FFC_PARAM_FLAG_VALIDATE_PQ, 0);
    ossl_ffc_params_enable_flags(&copy, FFC_PARAM_FLAG_VALIDATE_G, 1);
    CHECK(ossl_ffc_params_FIPS186_2_gen_verify(NULL, &copy, FFC_PARAM_MODE_VERIFY,
        FFC_PARAM_TYPE_DSA, 1024, 160, &status, NULL) == FFC_PARAM_RET_STATUS_UNVERIFIABLE_G);
    ossl_ffc_params_cleanup(&copy);
    ossl_ffc_params_cleanup(&params);
}

static void test_canonical_generation(void)
{
    FFC_PARAMS params, copy, seeded;
    int status;

    ossl_ffc_params_init(&params);
    ossl_ffc_params_init(&copy);
    ossl_ffc_params_init(&seeded);
    CHECK(ossl_ffc_params_FIPS186_4_generate(NULL, &params, FFC_PARAM_TYPE_DH,
                                           1024, 0, &status, NULL));
    check_domain(&params, 1024, 160);
    CHECK(ossl_ffc_params_copy(&copy, &params));
    CHECK(ossl_ffc_params_set_seed(&seeded, params.seed, params.seedlen));
    CHECK(ossl_ffc_params_FIPS186_4_generate(NULL, &seeded, FFC_PARAM_TYPE_DH, 1024, 160, &status, NULL));
    CHECK(ossl_ffc_params_cmp(&params, &seeded, 0));
    ossl_ffc_params_cleanup(&seeded);
    ossl_ffc_params_set_gindex(&params, 7);
    CHECK(ossl_ffc_set_digest(&params, "SHA1", "provider=default"));
    CHECK(ossl_ffc_params_FIPS186_4_generate(NULL, &params, FFC_PARAM_TYPE_DSA,
                                           1024, 160, &status, NULL));
    check_domain(&params, 1024, 160);
    CHECK(BN_cmp(copy.p, params.p) == 0 && BN_cmp(copy.q, params.q) == 0);
    ossl_ffc_params_set_gindex(&copy, 7);
    CHECK(ossl_ffc_params_FIPS186_4_generate(NULL, &copy, FFC_PARAM_TYPE_DH,
                                           1024, 160, &status, NULL));
    CHECK(ossl_ffc_params_cmp(&params, &copy, 0));
    ossl_ffc_params_cleanup(&copy);
    ossl_ffc_params_cleanup(&params);
}

static void test_generator_only(void)
{
    FFC_PARAMS params;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, "DH", "provider=default");
    EVP_PKEY *domain = NULL;
    BIGNUM *p = NULL, *q = NULL;
    int status;

    CHECK(ctx != NULL && EVP_PKEY_paramgen_init(ctx) > 0);
    CHECK(EVP_PKEY_CTX_set_dh_rfc5114(ctx, 2) > 0);
    CHECK(EVP_PKEY_paramgen(ctx, &domain) > 0);
    CHECK(EVP_PKEY_get_bn_param(domain, OSSL_PKEY_PARAM_FFC_P, &p) == 1);
    CHECK(EVP_PKEY_get_bn_param(domain, OSSL_PKEY_PARAM_FFC_Q, &q) == 1);
    ossl_ffc_params_init(&params);
    ossl_ffc_params_set0_pqg(&params, p, q, NULL);
    CHECK(ossl_ffc_params_FIPS186_4_generate(NULL, &params, FFC_PARAM_TYPE_DH, 2048, 224, &status, NULL));
    check_domain(&params, 2048, 224);
    CHECK(ossl_ffc_params_FIPS186_4_generate(NULL, &params, FFC_PARAM_TYPE_DSA, 2048, 224, &status, NULL));
    check_domain(&params, 2048, 224);
    CHECK(ossl_ffc_params_FIPS186_2_generate(NULL, &params, FFC_PARAM_TYPE_DSA, 2048, 224, &status, NULL));
    check_domain(&params, 2048, 224);
    ossl_ffc_params_cleanup(&params);
    EVP_PKEY_free(domain);
    EVP_PKEY_CTX_free(ctx);
}

static int cancel_generation(int stage, int count, BN_GENCB *callback)
{
    int *calls = BN_GENCB_get_arg(callback);

    (void)stage;
    (void)count;
    *calls += 1;
    return 0;
}

static void test_rejected_parameters(void)
{
    const unsigned char short_seed[] = { 0x5a };
    FFC_PARAMS params;
    int status;

    ossl_ffc_params_init(&params);
    CHECK(!ossl_ffc_params_FIPS186_4_generate(NULL, &params, FFC_PARAM_TYPE_DH,
                                            1024, 224, &status, NULL));
    CHECK(status == FFC_CHECK_BAD_LN_PAIR);
    ERR_clear_error();
    CHECK(!ossl_ffc_params_FIPS186_2_generate(NULL, &params, FFC_PARAM_TYPE_DSA,
                                            448, 160, &status, NULL));
    CHECK(status == FFC_CHECK_BAD_LN_PAIR);
    CHECK(ossl_ffc_params_set_seed(&params, short_seed, sizeof(short_seed)));
    CHECK(!ossl_ffc_params_FIPS186_2_generate(NULL, &params, FFC_PARAM_TYPE_DSA,
                                            1024, 160, &status, NULL));
    CHECK(status == FFC_CHECK_INVALID_SEED_SIZE);
    CHECK(!ossl_ffc_params_FIPS186_2_generate(NULL, &params, FFC_PARAM_TYPE_DSA,
                                            1024, 128, &status, NULL));
    CHECK(status == FFC_CHECK_INVALID_Q_VALUE);
    CHECK(!ossl_ffc_params_FIPS186_4_generate(NULL, &params, FFC_PARAM_TYPE_DH,
                                             1024, 128, &status, NULL));
    CHECK(status == FFC_CHECK_INVALID_Q_VALUE);
    CHECK(!ossl_ffc_params_FIPS186_4_generate(NULL, &params, FFC_PARAM_TYPE_DH,
                                            1024, 160, &status, NULL));
    CHECK(status == FFC_CHECK_INVALID_SEED_SIZE);
    CHECK(ossl_ffc_set_digest(&params, "unavailable-digest", "provider=default"));
    CHECK(!ossl_ffc_params_FIPS186_2_generate(NULL, &params, FFC_PARAM_TYPE_DSA, 1024, 160, &status, NULL));
    ERR_clear_error();
    CHECK(!ossl_ffc_params_FIPS186_4_generate(NULL, &params, FFC_PARAM_TYPE_DH, 1024, 160, &status, NULL));
    ERR_clear_error();
    ossl_ffc_params_cleanup(&params);

    BN_GENCB *callback = BN_GENCB_new();
    int calls = 0;
    CHECK(callback != NULL);
    BN_GENCB_set(callback, cancel_generation, &calls);
    ossl_ffc_params_init(&params);
    CHECK(!ossl_ffc_params_FIPS186_2_generate(NULL, &params, FFC_PARAM_TYPE_DSA, 1024, 160, &status, callback));
    CHECK(calls == 1);
    CHECK(!ossl_ffc_params_FIPS186_4_generate(NULL, &params, FFC_PARAM_TYPE_DH, 1024, 160, &status, callback));
    CHECK(calls == 2);
    ossl_ffc_params_cleanup(&params);
    BN_GENCB_free(callback);
}

int main(void)
{
    test_named_parameters();
    test_legacy_generation();
    test_canonical_generation();
    test_generator_only();
    test_rejected_parameters();
    puts("PASS Provider internal FFC parameters");
    return 0;
}
