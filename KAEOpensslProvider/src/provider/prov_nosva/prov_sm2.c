/*
 * Copyright 2025 Huawei Technologies Co.,Ltd.All rights reserved.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include <limits.h>
#include <pthread.h>
#include <openssl/asn1t.h>
#include <openssl/bn.h>
#include <openssl/core.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/proverr.h>
#include <openssl/rsa.h>
#include <openssl/types.h>

#include "prov.h"
#define KAE_PKEY_PUBLIC_DISPATCH
#include "prov_pkey.h"
#include <openssl/provider.h>
#include "internal/prov_packet.h"
#include "internal/prov_der_writer.h"
#include "../../adapter/common/kae_log.h"
#include "../../adapter/common/kae_types.h"
#include "../../adapter/nosva/algorithm/pkey/hpre_sm2.h"

#define SM3_DIGEST_LENGTH 32
#define SM2_MAX_DER_SIGNATURE_SIZE (2 * HPRE_SM2_KEY_BYTES + 8)

typedef struct {
    EVP_MD *md;
    HPRE_SM2_SESSION *session;
    int do_soft;
} SM2_PROV_CTX;

typedef struct {
    EC_KEY *ec_key;
    SM2_PROV_CTX sm2;
    void *soft_ctx;
    int operation;
} PROV_SM2_ASYM_CTX;

typedef struct {
    EC_KEY *ec_key;
    SM2_PROV_CTX sm2;
    void *soft_ctx;
    int operation;
    EVP_MD_CTX *mdctx;
    EVP_MD_CTX *message_mdctx;
    unsigned int flag_compute_z_digest : 1;
    unsigned int z_digest_valid : 1;
    unsigned char z_digest[SM3_DIGEST_LENGTH];
    unsigned char aid_buf[256];
    size_t aid_len;
    unsigned char *id;
    size_t id_len;
    int id_set;
} PROV_SM2_SIGN_CTX;

typedef struct {
    BIGNUM *x;
    BIGNUM *y;
    ASN1_OCTET_STRING *c3;
    ASN1_OCTET_STRING *c2;
} KAE_SM2_CIPHERTEXT;

ASN1_SEQUENCE(KAE_SM2_CIPHERTEXT) = {
    ASN1_SIMPLE(KAE_SM2_CIPHERTEXT, x, BIGNUM),
    ASN1_SIMPLE(KAE_SM2_CIPHERTEXT, y, BIGNUM),
    ASN1_SIMPLE(KAE_SM2_CIPHERTEXT, c3, ASN1_OCTET_STRING),
    ASN1_SIMPLE(KAE_SM2_CIPHERTEXT, c2, ASN1_OCTET_STRING),
} static_ASN1_SEQUENCE_END(KAE_SM2_CIPHERTEXT)

IMPLEMENT_STATIC_ASN1_ENCODE_FUNCTIONS(KAE_SM2_CIPHERTEXT)
IMPLEMENT_STATIC_ASN1_ALLOC_FUNCTIONS(KAE_SM2_CIPHERTEXT)

KAE_PKEY_KEYMGMT_DESCR(sm2, SM2);
static OSSL_FUNC_signature_digest_sign_fn kae_signature_sm2_digest_sign;
static OSSL_FUNC_signature_digest_verify_fn kae_signature_sm2_digest_verify;
KAE_PKEY_SIGNATURE_DESCR_EX(sm2, SM2,
    {OSSL_FUNC_SIGNATURE_DIGEST_SIGN, (void (*)(void))kae_signature_sm2_digest_sign},
    {OSSL_FUNC_SIGNATURE_DIGEST_VERIFY, (void (*)(void))kae_signature_sm2_digest_verify},);
KAE_PKEY_ASYM_CIPHER_DESCR(sm2, SM2);

static const OSSL_PARAM sm2_asym_cipher_known_settable_ctx_params[] = {
    OSSL_PARAM_utf8_string(OSSL_ASYM_CIPHER_PARAM_DIGEST, NULL, 0),
    OSSL_PARAM_utf8_string(OSSL_ASYM_CIPHER_PARAM_PROPERTIES, NULL, 0),
    OSSL_PARAM_utf8_string(OSSL_ASYM_CIPHER_PARAM_ENGINE, NULL, 0),
    OSSL_PARAM_END};

static const OSSL_PARAM sm2_asym_cipher_known_gettable_ctx_params[] = {
    OSSL_PARAM_utf8_string(OSSL_ASYM_CIPHER_PARAM_DIGEST, NULL, 0), OSSL_PARAM_END};

static const OSSL_PARAM sm2_sig_known_settable_ctx_params[] = {
    OSSL_PARAM_size_t(OSSL_SIGNATURE_PARAM_DIGEST_SIZE, NULL),
    OSSL_PARAM_utf8_string(OSSL_SIGNATURE_PARAM_DIGEST, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_DIST_ID, NULL, 0),
    OSSL_PARAM_END};

static const OSSL_PARAM sm2_sig_known_gettable_ctx_params[] = {
    OSSL_PARAM_octet_string(OSSL_SIGNATURE_PARAM_ALGORITHM_ID, NULL, 0),
    OSSL_PARAM_size_t(OSSL_SIGNATURE_PARAM_DIGEST_SIZE, NULL),
    OSSL_PARAM_utf8_string(OSSL_SIGNATURE_PARAM_DIGEST, NULL, 0),
    OSSL_PARAM_END};

static void *kae_keymgmt_sm2_new(void *provctx)
{
    if (!get_default_sm2_keymgmt().new_fun) {
        US_WARN("failed to get sm2 keymgmt new function.");
        return NULL;
    }

    return get_default_sm2_keymgmt().new_fun(OSSL_PROVIDER_get0_provider_ctx(get_default_sm2_keymgmt().prov));
}

static void kae_keymgmt_sm2_free(void *keydata)
{
    if (!get_default_sm2_keymgmt().free) {
        US_WARN("failed to get sm2 keymgmt free function.");
        return;
    }

    get_default_sm2_keymgmt().free(keydata);
}

static int kae_keymgmt_sm2_get_params(void *key, OSSL_PARAM params[])
{
    if (!get_default_sm2_keymgmt().get_params) {
        US_WARN("failed to get sm2 keymgmt get_params function.");
        return KAE_P_FAIL;
    }

    return get_default_sm2_keymgmt().get_params(key, params);
}

static const OSSL_PARAM *kae_keymgmt_sm2_gettable_params(void *provctx)
{
    if (!get_default_sm2_keymgmt().gettable_params) {
        US_WARN("failed to get sm2 keymgmt gettable_params function.");
        return NULL;
    }

    return get_default_sm2_keymgmt().gettable_params(OSSL_PROVIDER_get0_provider_ctx(get_default_sm2_keymgmt().prov));
}

static int kae_keymgmt_sm2_set_params(void *key, const OSSL_PARAM params[])
{
    if (!get_default_sm2_keymgmt().set_params) {
        US_WARN("failed to get sm2 keymgmt set_params function.");
        return KAE_P_FAIL;
    }

    return get_default_sm2_keymgmt().set_params(key, params);
}

static const OSSL_PARAM *kae_keymgmt_sm2_settable_params(ossl_unused void *provctx)
{
    if (!get_default_sm2_keymgmt().settable_params) {
        US_WARN("failed to get sm2 keymgmt settable_params function.");
        return NULL;
    }

    return get_default_sm2_keymgmt().settable_params(OSSL_PROVIDER_get0_provider_ctx(get_default_sm2_keymgmt().prov));
}

static void *kae_keymgmt_sm2_gen_init(void *provctx, int selection, const OSSL_PARAM params[])
{
    if (!get_default_sm2_keymgmt().gen_init) {
        US_WARN("failed to get sm2 keymgmt gen_init function.");
        return NULL;
    }

    return get_default_sm2_keymgmt().gen_init(OSSL_PROVIDER_get0_provider_ctx(get_default_sm2_keymgmt().prov), selection, params);
}

static int kae_keymgmt_sm2_gen_set_template(void *genctx, void *templates)
{
    if (!get_default_sm2_keymgmt().gen_set_template) {
        US_WARN("failed to get sm2 keymgmt gen_set_template function.");
        return KAE_P_FAIL;
    }

    return get_default_sm2_keymgmt().gen_set_template(genctx, templates);
}

static int kae_keymgmt_sm2_gen_set_params(void *genctx, const OSSL_PARAM params[])
{
    if (!get_default_sm2_keymgmt().gen_set_params) {
        US_WARN("failed to get sm2 keymgmt gen_set_params function.");
        return KAE_P_FAIL;
    }

    return get_default_sm2_keymgmt().gen_set_params(genctx, params);
}

static const OSSL_PARAM *kae_keymgmt_sm2_gen_settable_params(ossl_unused void *genctx, ossl_unused void *provctx)
{
    if (!get_default_sm2_keymgmt().gen_settable_params) {
        US_WARN("failed to get sm2 keymgmt gen_settable_params function.");
        return NULL;
    }

    return get_default_sm2_keymgmt().gen_settable_params(genctx, OSSL_PROVIDER_get0_provider_ctx(get_default_sm2_keymgmt().prov));
}

static int sm2_normalize_public_key(EC_KEY *key)
{
    const EC_GROUP *group = EC_KEY_get0_group(key);
    const EC_POINT *public = EC_KEY_get0_public_key(key);
    BN_CTX *bnctx = NULL;
    BIGNUM *x, *y;
    EC_POINT *affine = NULL;
    int ret = 0;

    if (public == NULL)
        return 1;
    bnctx = BN_CTX_new();
    affine = EC_POINT_new(group);
    if (bnctx == NULL || affine == NULL)
        goto end;
    BN_CTX_start(bnctx);
    x = BN_CTX_get(bnctx);
    y = BN_CTX_get(bnctx);
    /* Normalize once at key creation, not on every Z hash / hardware import. */
    ret = y != NULL && EC_POINT_get_affine_coordinates(group, public, x, y, bnctx) &&
        EC_POINT_set_affine_coordinates(group, affine, x, y, bnctx) &&
        EC_KEY_set_public_key(key, affine);
    BN_CTX_end(bnctx);
end:
    EC_POINT_free(affine);
    BN_CTX_free(bnctx);
    return ret;
}

static void *kae_keymgmt_sm2_gen(void *genctx, OSSL_CALLBACK *osslcb, void *cbarg)
{
    EC_KEY *key;
    // todo; use hardware?
    if (!get_default_sm2_keymgmt().gen) {
        US_WARN("failed to get sm2 keymgmt gen function.");
        return NULL;
    }

    key = get_default_sm2_keymgmt().gen(genctx, osslcb, cbarg);
    if (key != NULL && !sm2_normalize_public_key(key)) {
        get_default_sm2_keymgmt().free(key);
        key = NULL;
    }
    return key;
}

static void kae_keymgmt_sm2_gen_cleanup(void *genctx)
{
    if (!get_default_sm2_keymgmt().gen_cleanup) {
        US_WARN("failed to get sm2 keymgmt gen_cleanup function.");
        return;
    }

    get_default_sm2_keymgmt().gen_cleanup(genctx);
}

static void *kae_keymgmt_sm2_load(const void *reference, size_t reference_sz)
{
    if (!get_default_sm2_keymgmt().load) {
        US_WARN("failed to get sm2 keymgmt load function.");
        return NULL;
    }

    return get_default_sm2_keymgmt().load(reference, reference_sz);
}

static int kae_keymgmt_sm2_has(const void *keydata, int selection)
{
    if (!get_default_sm2_keymgmt().has) {
        US_WARN("failed to get sm2 keymgmt has function.");
        return KAE_P_FAIL;
    }

    return get_default_sm2_keymgmt().has(keydata, selection);
}

static int kae_keymgmt_sm2_validate(const void *keydata, int selection, int checktype)
{
    if (!get_default_sm2_keymgmt().validate) {
        US_WARN("failed to get sm2 keymgmt validate function.");
        return KAE_P_FAIL;
    }

    return get_default_sm2_keymgmt().validate(keydata, selection, checktype);
}

static int kae_keymgmt_sm2_match(const void *keydata1, const void *keydata2, int selection)
{
    if (!get_default_sm2_keymgmt().match) {
        US_WARN("failed to get sm2 keymgmt validate function.");
        return KAE_P_FAIL;
    }

    return get_default_sm2_keymgmt().match(keydata1, keydata2, selection);
}

static int kae_keymgmt_sm2_import(void *keydata, int selection, const OSSL_PARAM params[])
{
    if (!get_default_sm2_keymgmt().import) {
        US_WARN("failed to get sm2 keymgmt import function.");
        return KAE_P_FAIL;
    }

    return get_default_sm2_keymgmt().import(keydata, selection, params) &&
        sm2_normalize_public_key(keydata);
}

static const OSSL_PARAM *kae_keymgmt_sm2_import_types(int selection)
{
    if (!get_default_sm2_keymgmt().import_types) {
        US_WARN("failed to get sm2 keymgmt import_types function.");
        return NULL;
    }

    return get_default_sm2_keymgmt().import_types(selection);
}

static int kae_keymgmt_sm2_export(void *keydata, int selection, OSSL_CALLBACK *param_callback, void *cbarg)
{
    if (!get_default_sm2_keymgmt().export_fun) {
        US_WARN("failed to get sm2 keymgmt export function.");
        return KAE_P_FAIL;
    }

    return get_default_sm2_keymgmt().export_fun(keydata, selection, param_callback, cbarg);
}

static const OSSL_PARAM *kae_keymgmt_sm2_export_types(int selection)
{
    if (!get_default_sm2_keymgmt().export_types) {
        US_WARN("failed to get sm2 keymgmt export_types function.");
        return NULL;
    }

    return get_default_sm2_keymgmt().export_types(selection);
}

static void *kae_keymgmt_sm2_dup(const void *keydata_from, int selection)
{
    if (!get_default_sm2_keymgmt().dup) {
        US_WARN("failed to get sm2 keymgmt dup function.");
        return NULL;
    }

    return get_default_sm2_keymgmt().dup(keydata_from, selection);
}

static const char *kae_keymgmt_sm2_query_operation_name(int operation_id)
{
    if (!get_default_sm2_keymgmt().query_operation_name) {
        US_WARN("failed to get sm2 keymgmt query_operation_name function.");
        return NULL;
    }

    return get_default_sm2_keymgmt().query_operation_name(operation_id);
}

static int sm2_ctx_init(SM2_PROV_CTX *ctx)
{
    OSSL_LIB_CTX *libctx = kae_soft_libctx();

    if (libctx == NULL)
        return 0;
    ctx->md = EVP_MD_fetch(libctx, "SM3", "provider=default");
    return ctx->md != NULL;
}

static void sm2_ctx_reset_session(SM2_PROV_CTX *ctx)
{
    hpre_sm2_session_free(ctx->session);
    ctx->session = NULL;
    ctx->do_soft = 0;
}

static void sm2_ctx_cleanup(SM2_PROV_CTX *ctx)
{
    sm2_ctx_reset_session(ctx);
    EVP_MD_free(ctx->md);
}

static int sm2_prepare(SM2_PROV_CTX *ctx, EC_KEY *key)
{
    extern int sm2_switch_soft;

    if (sm2_switch_soft || ctx->do_soft)
        return 0;
    if (ctx->session == NULL)
        ctx->session = hpre_sm2_session_new(kae_soft_libctx(), ctx->md, key);
    ctx->do_soft = ctx->session == NULL;
    return !ctx->do_soft;
}

static int sm2_ctx_dup(SM2_PROV_CTX *dst, const SM2_PROV_CTX *src)
{
    if (!EVP_MD_up_ref(src->md))
        return 0;
    dst->md = src->md;
    dst->do_soft = src->do_soft;
    /* The copy acquires its own session on first hardware use. */
    return 1;
}

static void *kae_asym_cipher_sm2_newctx(void *provctx)
{
    KAE_PKEY_ASYM_CIPHER method = get_default_sm2_asym_cipher();
    PROV_SM2_ASYM_CTX *ctx = OPENSSL_zalloc(sizeof(*ctx));

    if (ctx == NULL)
        return NULL;
    if (method.newctx == NULL ||
        (ctx->soft_ctx = method.newctx(OSSL_PROVIDER_get0_provider_ctx(method.prov))) == NULL ||
        !sm2_ctx_init(&ctx->sm2)) {
        kae_asym_cipher_sm2_freectx(ctx);
        return NULL;
    }
    return ctx;
}

static int kae_asym_cipher_sm2_set_ctx_params(void *vctx, const OSSL_PARAM params[])
{
    PROV_SM2_ASYM_CTX *ctx = vctx;
    KAE_PKEY_ASYM_CIPHER method = get_default_sm2_asym_cipher();
    const OSSL_PARAM *p;
    EVP_MD *md;

    if (params == NULL)
        return 1;
    if (!method.set_ctx_params(ctx->soft_ctx, params))
        return 0;
    p = OSSL_PARAM_locate_const(params, OSSL_ASYM_CIPHER_PARAM_DIGEST);
    if (p == NULL)
        return 1;
    md = EVP_MD_fetch(kae_soft_libctx(), p->data, "provider=default");
    if (md == NULL)
        return 0;
    sm2_ctx_reset_session(&ctx->sm2);
    EVP_MD_free(ctx->sm2.md);
    ctx->sm2.md = md;
    return 1;
}

static int sm2_asym_init(PROV_SM2_ASYM_CTX *ctx, EC_KEY *key, const OSSL_PARAM params[], int decrypt)
{
    KAE_PKEY_ASYM_CIPHER method = get_default_sm2_asym_cipher();
    OSSL_FUNC_asym_cipher_encrypt_init_fn *init = decrypt ? method.decrypt_init : method.encrypt_init;

    if (ctx == NULL || (key == NULL && ctx->ec_key == NULL))
        return 0;
    if (!init(ctx->soft_ctx, key, params))
        return 0;
    if (key != NULL) {
        if (!EC_KEY_up_ref(key))
            return 0;
        EC_KEY_free(ctx->ec_key);
        ctx->ec_key = key;
    }
    sm2_ctx_reset_session(&ctx->sm2);
    ctx->operation = decrypt;
    return kae_asym_cipher_sm2_set_ctx_params(ctx, params);
}

static int kae_asym_cipher_sm2_encrypt_init(void *ctx, void *key, const OSSL_PARAM params[])
{
    return sm2_asym_init(ctx, key, params, 0);
}

static int kae_asym_cipher_sm2_decrypt_init(void *ctx, void *key, const OSSL_PARAM params[])
{
    return sm2_asym_init(ctx, key, params, 1);
}

struct sm2_ciphertext_output {
    unsigned char *out;
    size_t outsize;
    size_t *outlen;
};

static int sm2_encode_ciphertext(const HPRE_SM2_CIPHERTEXT *ciphertext, void *arg)
{
    struct sm2_ciphertext_output *output = arg;
    KAE_SM2_CIPHERTEXT *der = KAE_SM2_CIPHERTEXT_new();
    unsigned char *out = output->out;
    int len, ok = 0;

    if (der == NULL)
        return 0;
    if (ciphertext->x.len > HPRE_SM2_KEY_BYTES || ciphertext->y.len > HPRE_SM2_KEY_BYTES ||
        ciphertext->c2.len > INT_MAX || ciphertext->c3.len > EVP_MAX_MD_SIZE ||
        BN_bin2bn(ciphertext->x.data, ciphertext->x.len, der->x) == NULL ||
        BN_bin2bn(ciphertext->y.data, ciphertext->y.len, der->y) == NULL ||
        !ASN1_OCTET_STRING_set(der->c2, ciphertext->c2.data, ciphertext->c2.len) ||
        !ASN1_OCTET_STRING_set(der->c3, ciphertext->c3.data, ciphertext->c3.len))
        goto done;

    len = i2d_KAE_SM2_CIPHERTEXT(der, NULL);
    if (len > 0 && (size_t)len <= output->outsize && i2d_KAE_SM2_CIPHERTEXT(der, &out) == len) {
        *output->outlen = len;
        ok = 1;
    }
done:
    KAE_SM2_CIPHERTEXT_free(der);
    return ok;
}

static int sm2_hw_decrypt(HPRE_SM2_SESSION *session, unsigned char *out, size_t outsize,
    size_t *outlen, const unsigned char *in, size_t inlen)
{
    unsigned char x[HPRE_SM2_KEY_BYTES], y[HPRE_SM2_KEY_BYTES];
    const unsigned char *p = in;
    KAE_SM2_CIPHERTEXT *der;
    HPRE_SM2_CIPHERTEXT ciphertext;
    int ok = 0;

    if (inlen > LONG_MAX)
        return 0;
    der = d2i_KAE_SM2_CIPHERTEXT(NULL, &p, inlen);
    if (der == NULL)
        return 0;
    if (p != in + inlen || BN_is_negative(der->x) || BN_is_negative(der->y) ||
        BN_num_bytes(der->x) > sizeof(x) || BN_num_bytes(der->y) > sizeof(y) ||
        der->c2->length <= 0 || der->c3->length <= 0)
        goto done;

    ciphertext.x = (HPRE_SM2_BYTES){x, BN_bn2bin(der->x, x)};
    ciphertext.y = (HPRE_SM2_BYTES){y, BN_bn2bin(der->y, y)};
    ciphertext.c2 = (HPRE_SM2_BYTES){der->c2->data, der->c2->length};
    ciphertext.c3 = (HPRE_SM2_BYTES){der->c3->data, der->c3->length};
    ok = hpre_sm2_decrypt(session, &ciphertext, out, outsize, outlen);
done:
    KAE_SM2_CIPHERTEXT_free(der);
    return ok;
}

static int sm2_asym_crypt(PROV_SM2_ASYM_CTX *ctx, unsigned char *out, size_t *outlen,
    size_t outsize, const unsigned char *in, size_t inlen, int decrypt)
{
    KAE_PKEY_ASYM_CIPHER method = get_default_sm2_asym_cipher();
    OSSL_FUNC_asym_cipher_encrypt_fn *soft = decrypt ? method.decrypt : method.encrypt;
    size_t required = 0;

    if (ctx == NULL || ctx->ec_key == NULL || outlen == NULL || ctx->operation != decrypt)
        return 0;
    if (out == NULL)
        return soft(ctx->soft_ctx, NULL, outlen, 0, in, inlen);
    if (!soft(ctx->soft_ctx, NULL, &required, 0, in, inlen) || outsize < required)
        return 0;
    if (sm2_prepare(&ctx->sm2, ctx->ec_key)) {
        struct sm2_ciphertext_output output = {out, outsize, outlen};
        HPRE_SM2_SESSION *session = ctx->sm2.session;
        int ok = decrypt ? sm2_hw_decrypt(session, out, outsize, outlen, in, inlen) :
            hpre_sm2_encrypt(session, (HPRE_SM2_BYTES){in, inlen}, sm2_encode_ciphertext, &output);

        if (ok)
            return 1;
    }
    return soft(ctx->soft_ctx, out, outlen, outsize, in, inlen);
}

static int kae_asym_cipher_sm2_encrypt(void *ctx, unsigned char *out, size_t *outlen,
    size_t outsize, const unsigned char *in, size_t inlen)
{
    return sm2_asym_crypt(ctx, out, outlen, outsize, in, inlen, 0);
}

static int kae_asym_cipher_sm2_decrypt(void *ctx, unsigned char *out, size_t *outlen,
    size_t outsize, const unsigned char *in, size_t inlen)
{
    return sm2_asym_crypt(ctx, out, outlen, outsize, in, inlen, 1);
}

static void kae_asym_cipher_sm2_freectx(void *vctx)
{
    PROV_SM2_ASYM_CTX *ctx = vctx;
    if (ctx == NULL)
        return;
    if (ctx->soft_ctx != NULL)
        get_default_sm2_asym_cipher().freectx(ctx->soft_ctx);
    sm2_ctx_cleanup(&ctx->sm2);
    EC_KEY_free(ctx->ec_key);
    OPENSSL_free(ctx);
}

static void *kae_asym_cipher_sm2_dupctx(void *vctx)
{
    PROV_SM2_ASYM_CTX *src = vctx, *dst = OPENSSL_zalloc(sizeof(*dst));
    if (dst == NULL)
        return NULL;
    dst->operation = src->operation;
    dst->soft_ctx = get_default_sm2_asym_cipher().dupctx(src->soft_ctx);
    if (dst->soft_ctx == NULL || !sm2_ctx_dup(&dst->sm2, &src->sm2))
        goto err;
    if (src->ec_key != NULL) {
        if (!EC_KEY_up_ref(src->ec_key))
            goto err;
        dst->ec_key = src->ec_key;
    }
    return dst;
err:
    kae_asym_cipher_sm2_freectx(dst);
    return NULL;
}

static int kae_asym_cipher_sm2_get_ctx_params(void *vctx, OSSL_PARAM params[])
{
    PROV_SM2_ASYM_CTX *ctx = vctx;
    return get_default_sm2_asym_cipher().get_ctx_params(ctx->soft_ctx, params);
}

static const OSSL_PARAM *kae_asym_cipher_sm2_gettable_ctx_params(void *ctx, void *provctx)
{
    return sm2_asym_cipher_known_gettable_ctx_params;
}

static const OSSL_PARAM *kae_asym_cipher_sm2_settable_ctx_params(void *ctx, void *provctx)
{
    return sm2_asym_cipher_known_settable_ctx_params;
}

static void *kae_signature_sm2_newctx(void *provctx, const char *propq)
{
    PROV_SM2_SIGN_CTX *ctx = OPENSSL_zalloc(sizeof(*ctx));

    if (ctx == NULL)
        return NULL;
    ctx->mdctx = EVP_MD_CTX_new();
    if (ctx->mdctx == NULL || !sm2_ctx_init(&ctx->sm2)) {
        kae_signature_sm2_freectx(ctx);
        return NULL;
    }
    ctx->flag_compute_z_digest = 1;
    return ctx;
}

static int kae_signature_sm2_set_ctx_params(void *vctx, const OSSL_PARAM params[])
{
    PROV_SM2_SIGN_CTX *ctx = vctx;
    const OSSL_PARAM *p;
    void *id = NULL;
    size_t idlen = 0, mdsize;

    if (ctx == NULL)
        return 0;
    if (params == NULL)
        return 1;
    p = OSSL_PARAM_locate_const(params, OSSL_SIGNATURE_PARAM_DIGEST);
    if (p != NULL && (p->data_type != OSSL_PARAM_UTF8_STRING ||
        !EVP_MD_is_a(ctx->sm2.md, p->data)))
        return 0;
    p = OSSL_PARAM_locate_const(params, OSSL_SIGNATURE_PARAM_DIGEST_SIZE);
    if (p != NULL && (!OSSL_PARAM_get_size_t(p, &mdsize) || mdsize != SM3_DIGEST_LENGTH))
        return 0;
    p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_DIST_ID);
    if (p != NULL) {
        if (!ctx->flag_compute_z_digest || p->data_size >= UINT16_MAX / 8 ||
            !OSSL_PARAM_get_octet_string(p, &id, 0, &idlen))
            return 0;
        OPENSSL_free(ctx->id);
        ctx->id = id;
        ctx->id_len = idlen;
        ctx->id_set = 1;
        ctx->z_digest_valid = 0;
    }
    return 1;
}

static int sm2_sign_init(PROV_SM2_SIGN_CTX *ctx, EC_KEY *key, const OSSL_PARAM params[], int verify)
{
    if (ctx == NULL || (key == NULL && ctx->ec_key == NULL))
        return 0;
    if (key != NULL) {
        if (!EC_KEY_up_ref(key))
            return 0;
        sm2_ctx_reset_session(&ctx->sm2);
        EC_KEY_free(ctx->ec_key);
        ctx->ec_key = key;
    }
    if (ctx->soft_ctx != NULL) {
        get_default_sm2_signature().freectx(ctx->soft_ctx);
        ctx->soft_ctx = NULL;
    }
    ctx->sm2.do_soft = 0;
    ctx->flag_compute_z_digest = 1;
    ctx->z_digest_valid = 0;
    ctx->operation = verify;
    return kae_signature_sm2_set_ctx_params(ctx, params);
}

static int kae_signature_sm2_sign_init(void *ctx, void *key, const OSSL_PARAM params[])
{
    return sm2_sign_init(ctx, key, params, 0);
}

static int kae_signature_sm2_verify_init(void *ctx, void *key, const OSSL_PARAM params[])
{
    return sm2_sign_init(ctx, key, params, 1);
}

/* Raw fallback consumes the digest already computed with the caller's SM2 ID. */
static int sm2_signature_prepare_soft(PROV_SM2_SIGN_CTX *ctx)
{
    KAE_PKEY_SIGNATURE method = get_default_sm2_signature();
    OSSL_FUNC_signature_sign_init_fn *init = ctx->operation ? method.verify_init : method.sign_init;

    if (ctx->soft_ctx != NULL)
        return 1;
    if (method.newctx == NULL || init == NULL ||
        (ctx->soft_ctx = method.newctx(OSSL_PROVIDER_get0_provider_ctx(method.prov), "provider=default")) == NULL)
        return 0;
    if (!init(ctx->soft_ctx, ctx->ec_key, NULL)) {
        method.freectx(ctx->soft_ctx);
        ctx->soft_ctx = NULL;
        return 0;
    }
    return 1;
}

static int sm2_encode_signature(const HPRE_SM2_SIGNATURE *signature, unsigned char *out,
    size_t outsize, size_t *outlen)
{
    ECDSA_SIG *der = ECDSA_SIG_new();
    BIGNUM *r = BN_bin2bn(signature->r, sizeof(signature->r), NULL);
    BIGNUM *s = BN_bin2bn(signature->s, sizeof(signature->s), NULL);
    int len, ok = 0;

    if (der != NULL && r != NULL && s != NULL && ECDSA_SIG_set0(der, r, s)) {
        r = s = NULL;
        len = i2d_ECDSA_SIG(der, NULL);
        if (len > 0 && (size_t)len <= outsize && i2d_ECDSA_SIG(der, &out) == len) {
            *outlen = len;
            ok = 1;
        }
    }
    BN_free(r);
    BN_free(s);
    ECDSA_SIG_free(der);
    return ok;
}

static int sm2_decode_signature(const unsigned char *sig, size_t siglen, HPRE_SM2_SIGNATURE *signature)
{
    const unsigned char *p = sig;
    unsigned char canonical[SM2_MAX_DER_SIGNATURE_SIZE], *out = canonical;
    const BIGNUM *r, *s;
    ECDSA_SIG *der;
    int ok = 0;

    if (siglen > sizeof(canonical))
        return 0;
    der = d2i_ECDSA_SIG(NULL, &p, siglen);
    if (der == NULL)
        return 0;
    ECDSA_SIG_get0(der, &r, &s);
    if (p == sig + siglen && !BN_is_negative(r) && !BN_is_negative(s) && !BN_is_zero(r) && !BN_is_zero(s) &&
        BN_bn2binpad(r, signature->r, sizeof(signature->r)) == sizeof(signature->r) &&
        BN_bn2binpad(s, signature->s, sizeof(signature->s)) == sizeof(signature->s) &&
        i2d_ECDSA_SIG(der, &out) == (int)siglen && memcmp(sig, canonical, siglen) == 0)
        ok = 1;
    ECDSA_SIG_free(der);
    return ok;
}

static int kae_signature_sm2_sign(void *vctx, unsigned char *sig, size_t *siglen,
    size_t sigsize, const unsigned char *digest, size_t digestlen)
{
    PROV_SM2_SIGN_CTX *ctx = vctx;
    HPRE_SM2_SIGNATURE signature;
    int size;

    if (ctx == NULL || ctx->ec_key == NULL || siglen == NULL || ctx->operation != 0)
        return 0;
    size = ECDSA_size(ctx->ec_key);
    if (size <= 0)
        return 0;
    if (sig == NULL) {
        *siglen = size;
        return 1;
    }
    if (sigsize < (size_t)size || digestlen != SM3_DIGEST_LENGTH)
        return 0;
    if (sm2_prepare(&ctx->sm2, ctx->ec_key) &&
        hpre_sm2_sign(ctx->sm2.session, (HPRE_SM2_BYTES){digest, digestlen}, &signature) &&
        sm2_encode_signature(&signature, sig, sigsize, siglen))
        return 1;
    if (!sm2_signature_prepare_soft(ctx))
        return 0;
    return get_default_sm2_signature().sign(ctx->soft_ctx, sig, siglen, sigsize, digest, digestlen);
}

static int kae_signature_sm2_verify(void *vctx, const unsigned char *sig, size_t siglen,
    const unsigned char *digest, size_t digestlen)
{
    PROV_SM2_SIGN_CTX *ctx = vctx;
    HPRE_SM2_SIGNATURE signature;

    if (ctx == NULL || ctx->ec_key == NULL || ctx->operation != 1 || digestlen != SM3_DIGEST_LENGTH)
        return 0;
    if (sm2_prepare(&ctx->sm2, ctx->ec_key) && sm2_decode_signature(sig, siglen, &signature) &&
        hpre_sm2_verify(ctx->sm2.session, (HPRE_SM2_BYTES){digest, digestlen}, &signature))
        return 1;
    if (!sm2_signature_prepare_soft(ctx))
        return 0;
    return get_default_sm2_signature().verify(ctx->soft_ctx, sig, siglen, digest, digestlen);
}

static int kae_signature_sm2_verify_recover_init(void *ctx, void *key, const OSSL_PARAM params[])
{
    return 0;
}

static int kae_signature_sm2_verify_recover(void *ctx, unsigned char *out, size_t *outlen,
    size_t outsize, const unsigned char *sig, size_t siglen)
{
    return 0;
}

static int sm2_digest_init(PROV_SM2_SIGN_CTX *ctx, const char *mdname, EC_KEY *key,
    const OSSL_PARAM params[], int verify)
{
    WPACKET pkt;
    unsigned char *aid;
    if (ctx == NULL || (mdname != NULL && !EVP_MD_is_a(ctx->sm2.md, mdname)) ||
        !sm2_sign_init(ctx, key, params, verify))
        return 0;
    ctx->aid_len = 0;
    if (WPACKET_init_der(&pkt, ctx->aid_buf, sizeof(ctx->aid_buf)) &&
        ossl_DER_w_algorithmIdentifier_SM2_with_MD(&pkt, -1, ctx->ec_key, NID_sm3) &&
        WPACKET_finish(&pkt)) {
        WPACKET_get_total_written(&pkt, &ctx->aid_len);
        aid = WPACKET_get_curr(&pkt);
        memmove(ctx->aid_buf, aid, ctx->aid_len);
    }
    WPACKET_cleanup(&pkt);
    return EVP_DigestInit_ex2(ctx->mdctx, ctx->sm2.md, NULL);
}

static int kae_signature_sm2_digest_sign_init(void *ctx, const char *mdname, void *key,
    const OSSL_PARAM params[])
{
    return sm2_digest_init(ctx, mdname, key, params, 0);
}

static int kae_signature_sm2_digest_verify_init(void *ctx, const char *mdname, void *key,
    const OSSL_PARAM params[])
{
    return sm2_digest_init(ctx, mdname, key, params, 1);
}

static int sm2_compute_z_digest(unsigned char *out, const EVP_MD *md,
    const unsigned char *id, size_t idlen, const EC_KEY *key)
{
    const EC_GROUP *group = EC_KEY_get0_group(key);
    const EC_POINT *pub = EC_KEY_get0_public_key(key);
    EVP_MD_CTX *hash = NULL;
    BN_CTX *bnctx = NULL;
    BIGNUM *p, *params[6];
    unsigned char entl[2], *buf = NULL;
    int pbytes, ok = 0;

    if (group == NULL || pub == NULL || idlen >= UINT16_MAX / 8)
        return 0;
    hash = EVP_MD_CTX_new();
    bnctx = BN_CTX_new();
    if (hash == NULL || bnctx == NULL)
        goto done;

    BN_CTX_start(bnctx);
    p = BN_CTX_get(bnctx);
    for (size_t i = 0; i < sizeof(params) / sizeof(params[0]); i++)
        params[i] = BN_CTX_get(bnctx);
    if (params[5] == NULL || !EC_GROUP_get_curve(group, p, params[0], params[1], bnctx) ||
        !EC_POINT_get_affine_coordinates(group, EC_GROUP_get0_generator(group), params[2], params[3], bnctx) ||
        !EC_POINT_get_affine_coordinates(group, pub, params[4], params[5], bnctx))
        goto end;

    pbytes = BN_num_bytes(p);
    buf = OPENSSL_malloc(pbytes);
    entl[0] = (idlen * 8) >> 8;
    entl[1] = idlen * 8;
    if (buf == NULL || !EVP_DigestInit_ex2(hash, md, NULL) ||
        !EVP_DigestUpdate(hash, entl, sizeof(entl)) || (idlen != 0 && !EVP_DigestUpdate(hash, id, idlen)))
        goto end;

    for (size_t i = 0; i < sizeof(params) / sizeof(params[0]); i++) {
        if (BN_bn2binpad(params[i], buf, pbytes) != pbytes || !EVP_DigestUpdate(hash, buf, pbytes))
            goto end;
    }
    ok = EVP_DigestFinal_ex(hash, out, NULL);
end:
    BN_CTX_end(bnctx);
done:
    OPENSSL_free(buf);
    BN_CTX_free(bnctx);
    EVP_MD_CTX_free(hash);
    return ok;
}

static const unsigned char sm2_standard_id[] = "1234567812345678";
static int sm2_default_id_for_unset;
static int sm2_default_id_for_empty;

static int sm2_verify_default_id_probe(EVP_MD_CTX *ctx, EVP_PKEY *key, int set_empty_id)
{
    static const unsigned char message[] = "KAE SM2 default ID probe";
    static const unsigned char signature[] = {
    0x30, 0x45, 0x02, 0x20, 0x34, 0x2d, 0x8d, 0x7c, 0xda, 0xf0, 0x3a, 0x77,
    0xc8, 0x35, 0x3c, 0xc1, 0x67, 0xf0, 0x3f, 0xfb, 0x12, 0xee, 0xbc, 0x6e,
    0x74, 0x82, 0x78, 0x38, 0x0d, 0x0f, 0xa8, 0xd3, 0xb2, 0xd3, 0xb8, 0x15,
    0x02, 0x21, 0x00, 0xe6, 0xf3, 0x3f, 0x69, 0xbc, 0x7f, 0xbd, 0xf9, 0x07,
    0xea, 0x92, 0x48, 0xab, 0xfd, 0x77, 0xd5, 0x49, 0x9b, 0xec, 0x0b, 0x53,
    0x75, 0xf3, 0x0e, 0x0d, 0x82, 0x75, 0x5c, 0xf7, 0xf8, 0xb8, 0x7c,
    };

    if (EVP_MD_CTX_reset(ctx) <= 0 ||
        EVP_DigestVerifyInit_ex(ctx, NULL, "SM3", kae_soft_libctx(), "provider=default", key, NULL) <= 0)
        return 0;
    if (set_empty_id && EVP_PKEY_CTX_set1_id(EVP_MD_CTX_get_pkey_ctx(ctx), "", 0) <= 0)
        return 0;
    return EVP_DigestVerify(ctx, signature, sizeof(signature), message, sizeof(message) - 1) == 1;
}

static void sm2_detect_default_id(void)
{
    /* The signature above was generated with the standard ID. Some OpenSSL
     * distributions use it when the application leaves the ID unset or empty. */
    static const unsigned char public_key[] = {
    0x04, 0x15, 0xc7, 0x97, 0x1f, 0xb9, 0x59, 0x6a, 0x30, 0xfe, 0x90, 0x56,
    0x7c, 0x51, 0xed, 0x52, 0xdf, 0x7f, 0xf7, 0xdb, 0x2a, 0x69, 0x5a, 0x44,
    0xa7, 0xc8, 0xcc, 0xf8, 0xf9, 0x1d, 0x18, 0x0c, 0x1b, 0x24, 0x2d, 0xd6,
    0xd8, 0x4f, 0xcf, 0x65, 0x02, 0x9c, 0xb5, 0xc0, 0x30, 0xa1, 0x91, 0x4e,
    0xb9, 0x48, 0x77, 0x32, 0x9f, 0xd2, 0x68, 0xae, 0xf1, 0x72, 0xf9, 0xad,
    0xf1, 0xfe, 0xf0, 0xf0, 0x8c,
    };
    OSSL_PARAM params[] = {
        OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, "SM2", 0),
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, (void *)public_key, sizeof(public_key)),
        OSSL_PARAM_END
    };
    EVP_PKEY_CTX *pctx;
    EVP_PKEY *key = NULL;
    EVP_MD_CTX *ctx;
    int marked = ERR_set_mark();

    pctx = EVP_PKEY_CTX_new_from_name(kae_soft_libctx(), "SM2", "provider=default");
    ctx = EVP_MD_CTX_new();
    if (pctx != NULL && ctx != NULL && EVP_PKEY_fromdata_init(pctx) > 0 &&
        EVP_PKEY_fromdata(pctx, &key, EVP_PKEY_PUBLIC_KEY, params) > 0) {
        sm2_default_id_for_unset = sm2_verify_default_id_probe(ctx, key, 0);
        sm2_default_id_for_empty = sm2_verify_default_id_probe(ctx, key, 1);
    }
    EVP_PKEY_CTX_free(pctx);
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(key);
    if (marked)
        ERR_pop_to_mark();
    else
        ERR_clear_error();
}

static int sm2_get_z_digest(PROV_SM2_SIGN_CTX *ctx)
{
    static pthread_once_t default_id_once = PTHREAD_ONCE_INIT;
    const unsigned char *id = ctx->id;
    size_t id_len = ctx->id_len;

    if (ctx->z_digest_valid)
        return 1;
    if (id_len == 0) {
        if (pthread_once(&default_id_once, sm2_detect_default_id) != 0)
            return 0;
        if (ctx->id_set ? sm2_default_id_for_empty : sm2_default_id_for_unset) {
            id = sm2_standard_id;
            id_len = sizeof(sm2_standard_id) - 1;
        }
    }
    if (ctx->ec_key == NULL || !sm2_compute_z_digest(ctx->z_digest,
        ctx->sm2.md, id, id_len, ctx->ec_key))
        return 0;
    ctx->z_digest_valid = 1;
    return 1;
}

static int sm2_digest_z(PROV_SM2_SIGN_CTX *ctx)
{
    if (!ctx->flag_compute_z_digest)
        return 1;
    if (!sm2_get_z_digest(ctx) || !EVP_DigestUpdate(ctx->mdctx,
        ctx->z_digest, sizeof(ctx->z_digest)))
        return 0;
    ctx->flag_compute_z_digest = 0;
    return 1;
}

/* Preserve the message state without duplicating the hardware session. */
static int sm2_message_digest(PROV_SM2_SIGN_CTX *ctx, const unsigned char *data,
    size_t size, unsigned char *digest, unsigned int *digestlen)
{
    if (ctx->message_mdctx == NULL && (ctx->message_mdctx = EVP_MD_CTX_new()) == NULL)
        return 0;
    if (!EVP_MD_CTX_copy_ex(ctx->message_mdctx, ctx->mdctx))
        return 0;
    if (ctx->flag_compute_z_digest && (!sm2_get_z_digest(ctx) ||
        !EVP_DigestUpdate(ctx->message_mdctx, ctx->z_digest, sizeof(ctx->z_digest))))
        return 0;
    return EVP_DigestUpdate(ctx->message_mdctx, data, size) &&
        EVP_DigestFinal_ex(ctx->message_mdctx, digest, digestlen);
}

static int kae_signature_sm2_digest_sign(void *vctx, unsigned char *sig, size_t *siglen,
    size_t sigsize, const unsigned char *data, size_t size)
{
    PROV_SM2_SIGN_CTX *ctx = vctx;
    unsigned char digest[SM3_DIGEST_LENGTH];
    unsigned int digestlen = 0;

    if (sig == NULL)
        return kae_signature_sm2_sign(ctx, NULL, siglen, sigsize, NULL, 0);
    if (ctx == NULL || ctx->operation != 0 ||
        !sm2_message_digest(ctx, data, size, digest, &digestlen))
        return 0;
    return kae_signature_sm2_sign(ctx, sig, siglen, sigsize, digest, digestlen);
}

static int kae_signature_sm2_digest_verify(void *vctx, const unsigned char *sig,
    size_t siglen, const unsigned char *data, size_t size)
{
    PROV_SM2_SIGN_CTX *ctx = vctx;
    unsigned char digest[SM3_DIGEST_LENGTH];
    unsigned int digestlen = 0;

    if (ctx == NULL || ctx->operation != 1 ||
        !sm2_message_digest(ctx, data, size, digest, &digestlen))
        return 0;
    return kae_signature_sm2_verify(ctx, sig, siglen, digest, digestlen);
}

static int kae_signature_sm2_digest_sign_update(void *vctx, const unsigned char *data, size_t len)
{
    PROV_SM2_SIGN_CTX *ctx = vctx;
    return sm2_digest_z(ctx) && EVP_DigestUpdate(ctx->mdctx, data, len);
}

static int kae_signature_sm2_digest_verify_update(void *ctx, const unsigned char *data, size_t len)
{
    return kae_signature_sm2_digest_sign_update(ctx, data, len);
}

static int kae_signature_sm2_digest_sign_final(void *vctx, unsigned char *sig, size_t *siglen, size_t sigsize)
{
    PROV_SM2_SIGN_CTX *ctx = vctx;
    unsigned char digest[SM3_DIGEST_LENGTH];
    unsigned int len = 0;
    if (sig == NULL)
        return kae_signature_sm2_sign(ctx, NULL, siglen, sigsize, NULL, 0);
    if (!sm2_digest_z(ctx) || !EVP_DigestFinal_ex(ctx->mdctx, digest, &len))
        return 0;
    return kae_signature_sm2_sign(ctx, sig, siglen, sigsize, digest, len);
}

static int kae_signature_sm2_digest_verify_final(void *vctx, const unsigned char *sig, size_t siglen)
{
    PROV_SM2_SIGN_CTX *ctx = vctx;
    unsigned char digest[SM3_DIGEST_LENGTH];
    unsigned int len = 0;
    if (!sm2_digest_z(ctx) || !EVP_DigestFinal_ex(ctx->mdctx, digest, &len))
        return 0;
    return kae_signature_sm2_verify(ctx, sig, siglen, digest, len);
}

static void kae_signature_sm2_freectx(void *vctx)
{
    PROV_SM2_SIGN_CTX *ctx = vctx;
    if (ctx == NULL)
        return;
    if (ctx->soft_ctx != NULL)
        get_default_sm2_signature().freectx(ctx->soft_ctx);
    EVP_MD_CTX_free(ctx->message_mdctx);
    EVP_MD_CTX_free(ctx->mdctx);
    sm2_ctx_cleanup(&ctx->sm2);
    EC_KEY_free(ctx->ec_key);
    OPENSSL_free(ctx->id);
    OPENSSL_free(ctx);
}

static void *kae_signature_sm2_dupctx(void *vctx)
{
    PROV_SM2_SIGN_CTX *src = vctx, *dst = OPENSSL_zalloc(sizeof(*dst));

    if (dst == NULL)
        return NULL;
    dst->operation = src->operation;
    dst->flag_compute_z_digest = src->flag_compute_z_digest;
    dst->z_digest_valid = src->z_digest_valid;
    memcpy(dst->z_digest, src->z_digest, sizeof(dst->z_digest));
    dst->id_set = src->id_set;
    dst->id_len = src->id_len;
    dst->aid_len = src->aid_len;
    memcpy(dst->aid_buf, src->aid_buf, sizeof(dst->aid_buf));
    if (src->soft_ctx != NULL &&
        (dst->soft_ctx = get_default_sm2_signature().dupctx(src->soft_ctx)) == NULL)
        goto err;
    dst->mdctx = EVP_MD_CTX_new();
    if (dst->mdctx == NULL || !sm2_ctx_dup(&dst->sm2, &src->sm2) ||
        (EVP_MD_CTX_get0_md(src->mdctx) != NULL && !EVP_MD_CTX_copy_ex(dst->mdctx, src->mdctx)))
        goto err;
    if (src->ec_key != NULL) {
        if (!EC_KEY_up_ref(src->ec_key))
            goto err;
        dst->ec_key = src->ec_key;
    }
    if (src->id_len != 0 && (dst->id = OPENSSL_memdup(src->id, src->id_len)) == NULL)
        goto err;
    return dst;
err:
    kae_signature_sm2_freectx(dst);
    return NULL;
}

static int kae_signature_sm2_get_ctx_params(void *vctx, OSSL_PARAM params[])
{
    PROV_SM2_SIGN_CTX *ctx = vctx;
    OSSL_PARAM *p;
    p = OSSL_PARAM_locate(params, OSSL_SIGNATURE_PARAM_DIGEST);
    if (p != NULL && !OSSL_PARAM_set_utf8_string(p, "SM3"))
        return 0;
    p = OSSL_PARAM_locate(params, OSSL_SIGNATURE_PARAM_DIGEST_SIZE);
    if (p != NULL && !OSSL_PARAM_set_size_t(p, SM3_DIGEST_LENGTH))
        return 0;
    p = OSSL_PARAM_locate(params, OSSL_SIGNATURE_PARAM_ALGORITHM_ID);
    if (p != NULL && !OSSL_PARAM_set_octet_string(p, ctx->aid_buf, ctx->aid_len))
        return 0;
    return 1;
}

static const OSSL_PARAM *kae_signature_sm2_gettable_ctx_params(void *ctx, void *provctx)
{
    return sm2_sig_known_gettable_ctx_params;
}

static const OSSL_PARAM *kae_signature_sm2_settable_ctx_params(void *ctx, void *provctx)
{
    return sm2_sig_known_settable_ctx_params;
}

static int kae_signature_sm2_get_ctx_md_params(void *vctx, OSSL_PARAM params[])
{
    PROV_SM2_SIGN_CTX *ctx = vctx;
    return EVP_MD_CTX_get_params(ctx->mdctx, params);
}

static const OSSL_PARAM *kae_signature_sm2_gettable_ctx_md_params(void *vctx)
{
    PROV_SM2_SIGN_CTX *ctx = vctx;
    return EVP_MD_gettable_ctx_params(ctx->sm2.md);
}

static int kae_signature_sm2_set_ctx_md_params(void *vctx, const OSSL_PARAM params[])
{
    PROV_SM2_SIGN_CTX *ctx = vctx;
    return EVP_MD_CTX_set_params(ctx->mdctx, params);
}

static const OSSL_PARAM *kae_signature_sm2_settable_ctx_md_params(void *vctx)
{
    PROV_SM2_SIGN_CTX *ctx = vctx;
    return EVP_MD_settable_ctx_params(ctx->sm2.md);
}
