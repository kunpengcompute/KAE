/*
 * Copyright (c) 2026 Huawei Technologies Co., Ltd.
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

#include <openssl/rsa.h>
#include <openssl/err.h>
#include <openssl/evp.h>

#include "hpre_rsa.h"
#include "hpre_rsa_utils.h"
#include "hpre_wd.h"
#include "hpre_rsa_soft.h"


#include "../../utils/engine_types.h"
#include "../../../utils/engine_log.h"

#ifndef KAE_BORINGSSL
#include "hpre_sm2.h"
#ifdef KAE_920LITE
#include "../digests/sec_digests.h"
#else
#include "../dh/hpre_dh.h"
#endif
#include "../../async/async_poll.h"
#endif

#ifdef KAE_BORINGSSL
#include "../../../bssl/bssl_custom.h"
#endif

#ifndef OPENSSL_NO_RSA
const int RSAPKEYMETH_IDX;
#else
const int RSAPKEYMETH_IDX = -1;
#endif
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
#ifndef RSA_PKCS1_WITH_TLS_PADDING
#define RSA_PKCS1_WITH_TLS_PADDING 7
#endif

#ifndef RSA_MAX_PRIME_NUM
#define RSA_MAX_PRIME_NUM 15
#endif
#endif

#if OPENSSL_VERSION_NUMBER >= 0x30000000L
static int pkey_ctx_is_pss(EVP_PKEY_CTX *ctx)
{
    /* 1. 从 context 中获取 EVP_PKEY */
    EVP_PKEY *pk = EVP_PKEY_CTX_get0_pkey(ctx);
    if (pk == NULL)
        return 0;

    /* 2. 获取该 Key 的 NID 类型 */
    /* EVP_PKEY_is_a 是 3.0 新增的标配接口，用来判断算法名称 */
    if (EVP_PKEY_is_a(pk, "RSA-PSS")) {
        return 1;
    }

    return 0;
}
static int check_padding_md(const EVP_MD *md, int padding)
{
    int mdnid;

    if (!md)
        return 1;

    mdnid = EVP_MD_get_type(md);

    if (padding == RSA_NO_PADDING) {
        ERR_raise(ERR_LIB_RSA, RSA_R_INVALID_PADDING_MODE);
        return 0;
    }

    if (padding == RSA_X931_PADDING) {
        if (RSA_X931_hash_id(mdnid) == -1) {
            ERR_raise(ERR_LIB_RSA, RSA_R_INVALID_X931_DIGEST);
            return 0;
        }
    } else {
        switch (mdnid) {
            /* List of all supported RSA digests */
            case NID_sha1:
            case NID_sha224:
            case NID_sha256:
            case NID_sha384:
            case NID_sha512:
            case NID_sha512_224:
            case NID_sha512_256:
            case NID_md5:
            case NID_md5_sha1:
            case NID_md2:
            case NID_md4:
            case NID_mdc2:
            case NID_ripemd160:
            case NID_sha3_224:
            case NID_sha3_256:
            case NID_sha3_384:
            case NID_sha3_512:
                return 1;

            default:
                ERR_raise(ERR_LIB_RSA, RSA_R_INVALID_DIGEST);
                return 0;
        }
    }

    return 1;
}
/* 在文件头部声明指针 */
static EVP_PKEY_ASN1_METHOD *g_hpre_rsa_ameth = NULL;
void hpre_rsa_ameth_init(void)
{
    if (g_hpre_rsa_ameth != NULL)
        return;

    /* 1. 动态创建一个新的 ameth 对象 */
    /* 参数 6 是 RSA 的 NID，参数 0 是 flags */
    g_hpre_rsa_ameth = EVP_PKEY_asn1_new(EVP_PKEY_RSA, 0, "RSA", "KAE RSA method");
    if (g_hpre_rsa_ameth == NULL)
        return;

    /* 2. 设置必要的函数指针（如果需要接管 ASN1 编解码） */
    /* 对于翻译层来说，通常只需要这个对象存在即可 */
    /* EVP_PKEY_asn1_set_public(g_hpre_rsa_ameth, ...); */

    /* 3. 注册到全局列表 */
    //EVP_PKEY_asn1_add0(g_hpre_rsa_ameth);
}
#endif
const char *g_hpre_device = "hisi_hpre";
static RSA_METHOD *g_hpre_rsa_method;
static RSA_METHOD *g_soft_rsa_method;
static EVP_PKEY_METHOD *g_hpre_pkey_meth;

static int hpre_rsa_public_encrypt(int flen, const unsigned char *from,
		unsigned char *to, RSA *rsa, int padding);

static int hpre_rsa_private_encrypt(int flen, const unsigned char *from,
		unsigned char *to, RSA *rsa, int padding);

static int hpre_rsa_public_decrypt(int flen, const unsigned char *from,
		unsigned char *to, RSA *rsa, int padding);

static int hpre_rsa_private_decrypt(int flen, const unsigned char *from,
		unsigned char *to, RSA *rsa, int padding);

static int hpre_rsa_keygen(RSA *rsa, int bits, BIGNUM *e, BN_GENCB *cb);

static int hpre_rsa_mod_exp(BIGNUM *r0, const BIGNUM *I, RSA *rsa, BN_CTX *ctx);

static int hpre_bn_mod_exp(BIGNUM *r, const BIGNUM *a, const BIGNUM *p,
		const BIGNUM *m, BN_CTX *ctx, BN_MONT_CTX *m_ctx);

#ifdef KAE_GMSSL
static int hpre_evp_encrypt(EVP_PKEY_CTX *ctx, unsigned char *sig,
                            size_t *siglen, const unsigned char *tbs, size_t tbslen);

static int hpre_evp_decrypt(EVP_PKEY_CTX *ctx, unsigned char *out,
                            size_t *outlen, const unsigned char *in, size_t inlen);

static int hpre_evp_sign(EVP_PKEY_CTX *ctx, unsigned char *sig, size_t *siglen,
                         const unsigned char *tbs, size_t tbslen);

static int hpre_evp_verify(EVP_PKEY_CTX *ctx, const unsigned char *sig, size_t siglen,
                           const unsigned char *tbs, size_t tbslen);
#endif

#ifdef KAE_BORINGSSL
static int hpre_rsa_bssl_private_encrypt(RSA *rsa, size_t *out_len, uint8_t *out,
                         size_t max_out, const uint8_t *in, size_t in_len, int padding);

static int hpre_rsa_bssl_private_decrypt(RSA *rsa, size_t *out_len, uint8_t *out, size_t max_out,
                         const uint8_t *in, size_t in_len, int padding);

#endif

RSA_METHOD *hpre_get_rsa_methods(void)
{
	int ret = 1;

	if (g_hpre_rsa_method != NULL)
		return g_hpre_rsa_method;
	if (g_soft_rsa_method != NULL)
		return g_soft_rsa_method;
#if 0
	if (!kae_get_device(g_hpre_device)) {
		const RSA_METHOD *default_soft_method = RSA_PKCS1_OpenSSL();

		g_soft_rsa_method = RSA_meth_new("SOFT RSA METHOD", 0);
		ret &= RSA_meth_set_pub_enc(g_soft_rsa_method, RSA_meth_get_pub_enc(default_soft_method));
		ret &= RSA_meth_set_priv_enc(g_soft_rsa_method, RSA_meth_get_priv_enc(default_soft_method));
		ret &= RSA_meth_set_pub_dec(g_soft_rsa_method, RSA_meth_get_pub_dec(default_soft_method));
		ret &= RSA_meth_set_priv_dec(g_soft_rsa_method, RSA_meth_get_priv_dec(default_soft_method));
		ret &= RSA_meth_set_keygen(g_soft_rsa_method, hpre_rsa_soft_genkey);
		ret &= RSA_meth_set_mod_exp(g_soft_rsa_method, RSA_meth_get_mod_exp(default_soft_method));
		ret &= RSA_meth_set_bn_mod_exp(g_soft_rsa_method, RSA_meth_get_bn_mod_exp(default_soft_method));
		if (ret == 0) {
			US_ERR("Failed to set SOFT RSA methods");
			return NULL;
		}
		return g_soft_rsa_method;
	}
#endif
	g_hpre_rsa_method = RSA_meth_new("HPRE RSA method", 0);
	if (g_hpre_rsa_method == NULL) {
		KAEerr(KAE_F_HPRE_GET_RSA_METHODS, KAE_R_MALLOC_FAILURE);
		US_ERR("Failed to allocate HPRE RSA methods");
		return NULL;
	}

#ifdef KAE_BORINGSSL
	ret &= RSA_meth_set_priv_bssl(g_hpre_rsa_method, 
							hpre_rsa_bssl_private_encrypt, hpre_rsa_bssl_private_decrypt);
#else
	/* Software fallback caches Montgomery contexts on the caller's RSA key. */
	ret &= RSA_meth_set_init(g_hpre_rsa_method, RSA_meth_get_init(RSA_PKCS1_OpenSSL()));
	ret &= RSA_meth_set_finish(g_hpre_rsa_method, RSA_meth_get_finish(RSA_PKCS1_OpenSSL()));
	ret &= RSA_meth_set_pub_enc(g_hpre_rsa_method, hpre_rsa_public_encrypt);
	ret &= RSA_meth_set_pub_dec(g_hpre_rsa_method, hpre_rsa_public_decrypt);
	ret &= RSA_meth_set_priv_enc(g_hpre_rsa_method, hpre_rsa_private_encrypt);
	ret &= RSA_meth_set_priv_dec(g_hpre_rsa_method, hpre_rsa_private_decrypt);
	ret &= RSA_meth_set_keygen(g_hpre_rsa_method, hpre_rsa_keygen);
	ret &= RSA_meth_set_mod_exp(g_hpre_rsa_method, hpre_rsa_mod_exp);
	ret &= RSA_meth_set_bn_mod_exp(g_hpre_rsa_method, hpre_bn_mod_exp);
#endif

	if (ret == 0) {
		KAEerr(KAE_F_HPRE_GET_RSA_METHODS, KAE_R_RSA_SET_METHODS_FAILURE);
		US_ERR("Failed to set HPRE RSA methods");
		return NULL;
	}

	return g_hpre_rsa_method;
}

static void hpre_free_rsa_methods(void)
{
	if (g_hpre_rsa_method != NULL) {
		RSA_meth_free(g_hpre_rsa_method);
		g_hpre_rsa_method = NULL;
	}
	if (g_soft_rsa_method != NULL) {
		RSA_meth_free(g_soft_rsa_method);
		g_soft_rsa_method = NULL;
	}
}


int hpre_engine_ctx_poll(void *engine_ctx)
{
	hpre_engine_ctx_t *ctx = engine_ctx;

	return wcrypto_rsa_poll(ctx->qlist->kae_wd_queue, 1);
}

int hpre_module_init(void)
{
	/* init queue */
	wd_hpre_init_qnode_pool();

#ifdef KAE_GMSSL
    /* none */
#else
	(void)get_rsa_pkey_meth();
	(void)hpre_get_rsa_methods();
#endif

#ifndef KAE_BORINGSSL
	/* register async poll func */
	async_register_poll_fn_v1(ASYNC_TASK_WD_RSA, hpre_engine_ctx_poll);
#endif
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
    hpre_rsa_ameth_init();
#endif
    return 1;
}
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
static int hpre_rsa_ctrl(EVP_PKEY_CTX *ctx, int type, int p1, void *p2)
{
    //printf("Hpre CTRL Triggered\n");
    //printf("KAE_DEBUG: Received CTRL type: %d, p1: %d\n", type, p1);
    RSA_PKEY_CTX *rctx = EVP_PKEY_CTX_get_data(ctx);

    switch (type) {
        case EVP_PKEY_CTRL_RSA_PADDING:
            if ((p1 >= RSA_PKCS1_PADDING) && (p1 <= RSA_PKCS1_WITH_TLS_PADDING)) {
                if (p1 == RSA_PKCS1_WITH_TLS_PADDING) {
                    /* TLS 1.2 握手解密不需要额外的 MD 检查 */
                    rctx->pad_mode = p1;
                    return 1;
                }
                if (!check_padding_md(rctx->md, p1))
                    return 0;
                if (p1 == RSA_PKCS1_PSS_PADDING) {
                    if (!(EVP_PKEY_CTX_get_operation(ctx) & (EVP_PKEY_OP_SIGN | EVP_PKEY_OP_VERIFY)))
                        goto bad_pad;
                    if (!rctx->md)
                        rctx->md = EVP_sha1();
                } else if (pkey_ctx_is_pss(ctx)) {
                    goto bad_pad;
                }
                if (p1 == RSA_PKCS1_OAEP_PADDING) {
                    if (!(EVP_PKEY_CTX_get_operation(ctx) & EVP_PKEY_OP_TYPE_CRYPT))
                        goto bad_pad;
                    if (!rctx->md)
                        rctx->md = EVP_sha1();
                }
                rctx->pad_mode = p1;
                return 1;
            }
        bad_pad:
            ERR_raise(ERR_LIB_RSA, RSA_R_ILLEGAL_OR_UNSUPPORTED_PADDING_MODE);
            fprintf(stderr, "rsa illegal or upsupported padding mode!\n");
            return -2;

        case EVP_PKEY_CTRL_GET_RSA_PADDING:
            *(int *)p2 = rctx->pad_mode;
            return 1;

        case EVP_PKEY_CTRL_RSA_PSS_SALTLEN:
        case EVP_PKEY_CTRL_GET_RSA_PSS_SALTLEN:
            if (rctx->pad_mode != RSA_PKCS1_PSS_PADDING) {
                ERR_raise(ERR_LIB_RSA, RSA_R_INVALID_PSS_SALTLEN);
                return -2;
            }
            if (type == EVP_PKEY_CTRL_GET_RSA_PSS_SALTLEN) {
                *(int *)p2 = rctx->saltlen;
            } else {
                if (p1 < RSA_PSS_SALTLEN_MAX)
                    return -2;
                if (rctx->min_saltlen != -1) {
                    if (p1 == RSA_PSS_SALTLEN_AUTO && EVP_PKEY_CTX_get_operation(ctx) == EVP_PKEY_OP_VERIFY) {
                        ERR_raise(ERR_LIB_RSA, RSA_R_INVALID_PSS_SALTLEN);
                        return -2;
                    }
                    if ((p1 == RSA_PSS_SALTLEN_DIGEST && rctx->min_saltlen > EVP_MD_get_size(rctx->md)) ||
                        (p1 >= 0 && p1 < rctx->min_saltlen)) {
                        ERR_raise(ERR_LIB_RSA, RSA_R_PSS_SALTLEN_TOO_SMALL);
                        return 0;
                    }
                }
                rctx->saltlen = p1;
            }
            return 1;

        case EVP_PKEY_CTRL_RSA_KEYGEN_BITS:
            if (p1 < RSA_MIN_MODULUS_BITS) {
                ERR_raise(ERR_LIB_RSA, RSA_R_KEY_SIZE_TOO_SMALL);
                return -2;
            }
            rctx->nbits = p1;
            return 1;

        case EVP_PKEY_CTRL_RSA_KEYGEN_PUBEXP:
            if (p2 == NULL || !BN_is_odd((BIGNUM *)p2) || BN_is_one((BIGNUM *)p2)) {
                ERR_raise(ERR_LIB_RSA, RSA_R_BAD_E_VALUE);
                return -2;
            }
            BN_free(rctx->pub_exp);
            rctx->pub_exp = p2;
            return 1;

        case EVP_PKEY_CTRL_RSA_KEYGEN_PRIMES:
            if (p1 < RSA_DEFAULT_PRIME_NUM || p1 > RSA_MAX_PRIME_NUM) {
                ERR_raise(ERR_LIB_RSA, RSA_R_KEY_PRIME_NUM_INVALID);
                return -2;
            }
            rctx->primes = p1;
            return 1;

        case EVP_PKEY_CTRL_RSA_OAEP_MD:
        case EVP_PKEY_CTRL_GET_RSA_OAEP_MD:
            if (rctx->pad_mode != RSA_PKCS1_OAEP_PADDING) {
                ERR_raise(ERR_LIB_RSA, RSA_R_INVALID_PADDING_MODE);
                return -2;
            }
            if (type == EVP_PKEY_CTRL_GET_RSA_OAEP_MD)
                *(const EVP_MD **)p2 = rctx->md;
            else
                rctx->md = p2;
            return 1;

        case EVP_PKEY_CTRL_MD:
            if (!check_padding_md(p2, rctx->pad_mode))
                return 0;
            if (rctx->min_saltlen != -1) {
                if (EVP_MD_get_type(rctx->md) == EVP_MD_get_type(p2))
                    return 1;
                ERR_raise(ERR_LIB_RSA, RSA_R_DIGEST_NOT_ALLOWED);
                return 0;
            }
            rctx->md = p2;
            return 1;

        case EVP_PKEY_CTRL_GET_MD:
            *(const EVP_MD **)p2 = rctx->md;
            return 1;

        case EVP_PKEY_CTRL_RSA_MGF1_MD:
        case EVP_PKEY_CTRL_GET_RSA_MGF1_MD:
            if (rctx->pad_mode != RSA_PKCS1_PSS_PADDING && rctx->pad_mode != RSA_PKCS1_OAEP_PADDING) {
                ERR_raise(ERR_LIB_RSA, RSA_R_INVALID_MGF1_MD);
                return -2;
            }
            if (type == EVP_PKEY_CTRL_GET_RSA_MGF1_MD) {
                if (rctx->mgf1md)
                    *(const EVP_MD **)p2 = rctx->mgf1md;
                else
                    *(const EVP_MD **)p2 = rctx->md;
            } else {
                if (rctx->min_saltlen != -1) {
                    if (EVP_MD_get_type(rctx->mgf1md) == EVP_MD_get_type(p2))
                        return 1;
                    ERR_raise(ERR_LIB_RSA, RSA_R_MGF1_DIGEST_NOT_ALLOWED);
                    return 0;
                }
                rctx->mgf1md = p2;
            }
            return 1;

        case EVP_PKEY_CTRL_RSA_OAEP_LABEL:
            if (rctx->pad_mode != RSA_PKCS1_OAEP_PADDING) {
                ERR_raise(ERR_LIB_RSA, RSA_R_INVALID_PADDING_MODE);
                return -2;
            }
            OPENSSL_free(rctx->oaep_label);
            if (p2 && p1 > 0) {
                rctx->oaep_label = p2;
                rctx->oaep_labellen = p1;
            } else {
                rctx->oaep_label = NULL;
                rctx->oaep_labellen = 0;
            }
            return 1;

        case EVP_PKEY_CTRL_GET_RSA_OAEP_LABEL:
            if (rctx->pad_mode != RSA_PKCS1_OAEP_PADDING) {
                ERR_raise(ERR_LIB_RSA, RSA_R_INVALID_PADDING_MODE);
                return -2;
            }
            if (p2 == NULL) {
                ERR_raise(ERR_LIB_EVP, ERR_R_PASSED_NULL_PARAMETER);
                return 0;
            }
            *(unsigned char **)p2 = rctx->oaep_label;
            return rctx->oaep_labellen;

        case EVP_PKEY_CTRL_DIGESTINIT:
        case EVP_PKEY_CTRL_PKCS7_SIGN:
#ifndef OPENSSL_NO_CMS
        case EVP_PKEY_CTRL_CMS_SIGN:
#endif
            return 1;

        case EVP_PKEY_CTRL_PKCS7_ENCRYPT:
        case EVP_PKEY_CTRL_PKCS7_DECRYPT:
#ifndef OPENSSL_NO_CMS
        case EVP_PKEY_CTRL_CMS_DECRYPT:
        case EVP_PKEY_CTRL_CMS_ENCRYPT:
#endif
            if (!pkey_ctx_is_pss(ctx))
                return 1;
        /* fall through */
        case EVP_PKEY_CTRL_PEER_KEY:
            ERR_raise(ERR_LIB_RSA, RSA_R_OPERATION_NOT_SUPPORTED_FOR_THIS_KEYTYPE);
            return -2;

        default:
            return -2;
    }
}

static int hpre_rsa_ctrl_str(EVP_PKEY_CTX *ctx, const char *type, const char *value)
{
    if (value == NULL) {
        ERR_raise(ERR_LIB_RSA, RSA_R_VALUE_MISSING);
        return 0;
    }
    if (strcmp(type, "rsa_padding_mode") == 0) {
        int pm;

        if (strcmp(value, "pkcs1") == 0) {
            pm = RSA_PKCS1_PADDING;
        } else if (strcmp(value, "none") == 0) {
            pm = RSA_NO_PADDING;
        } else if (strcmp(value, "oeap") == 0) {
            pm = RSA_PKCS1_OAEP_PADDING;
        } else if (strcmp(value, "oaep") == 0) {
            pm = RSA_PKCS1_OAEP_PADDING;
        } else if (strcmp(value, "x931") == 0) {
            pm = RSA_X931_PADDING;
        } else if (strcmp(value, "pss") == 0) {
            pm = RSA_PKCS1_PSS_PADDING;
        } else {
            ERR_raise(ERR_LIB_RSA, RSA_R_UNKNOWN_PADDING_TYPE);
            return -2;
        }
        return EVP_PKEY_CTX_set_rsa_padding(ctx, pm);
    }

    if (strcmp(type, "rsa_pss_saltlen") == 0) {
        int saltlen;

        if (!strcmp(value, "digest"))
            saltlen = RSA_PSS_SALTLEN_DIGEST;
        else if (!strcmp(value, "max"))
            saltlen = RSA_PSS_SALTLEN_MAX;
        else if (!strcmp(value, "auto"))
            saltlen = RSA_PSS_SALTLEN_AUTO;
        else
            saltlen = atoi(value);
        return EVP_PKEY_CTX_set_rsa_pss_saltlen(ctx, saltlen);
    }

    if (strcmp(type, "rsa_keygen_bits") == 0) {
        int nbits = atoi(value);

        return EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, nbits);
    }

    if (strcmp(type, "rsa_keygen_pubexp") == 0) {
        int ret;

        BIGNUM *pubexp = NULL;
        if (!BN_asc2bn(&pubexp, value))
            return 0;
        ret = EVP_PKEY_CTX_set1_rsa_keygen_pubexp(ctx, pubexp);
        BN_free(pubexp);
        return ret;
    }

    if (strcmp(type, "rsa_keygen_primes") == 0) {
        int nprimes = atoi(value);

        return EVP_PKEY_CTX_set_rsa_keygen_primes(ctx, nprimes);
    }

    if (strcmp(type, "rsa_mgf1_md") == 0)
        return EVP_PKEY_CTX_md(ctx, EVP_PKEY_OP_TYPE_SIG | EVP_PKEY_OP_TYPE_CRYPT, EVP_PKEY_CTRL_RSA_MGF1_MD, value);

    if (pkey_ctx_is_pss(ctx)) {
        if (strcmp(type, "rsa_pss_keygen_mgf1_md") == 0)
            return EVP_PKEY_CTX_md(ctx, EVP_PKEY_OP_KEYGEN, EVP_PKEY_CTRL_RSA_MGF1_MD, value);

        if (strcmp(type, "rsa_pss_keygen_md") == 0)
            return EVP_PKEY_CTX_md(ctx, EVP_PKEY_OP_KEYGEN, EVP_PKEY_CTRL_MD, value);

        if (strcmp(type, "rsa_pss_keygen_saltlen") == 0) {
            int saltlen = atoi(value);

            return EVP_PKEY_CTX_set_rsa_pss_keygen_saltlen(ctx, saltlen);
        }
    }

    if (strcmp(type, "rsa_oaep_md") == 0)
        return EVP_PKEY_CTX_md(ctx, EVP_PKEY_OP_TYPE_CRYPT, EVP_PKEY_CTRL_RSA_OAEP_MD, value);

    if (strcmp(type, "rsa_oaep_label") == 0) {
        unsigned char *lab;
        long lablen;
        int ret;

        lab = OPENSSL_hexstr2buf(value, &lablen);
        if (!lab)
            return 0;
        ret = EVP_PKEY_CTX_set0_rsa_oaep_label(ctx, lab, lablen);
        if (ret <= 0)
            OPENSSL_free(lab);
        return ret;
    }

    return -2;
}
#endif

EVP_PKEY_METHOD *get_rsa_pkey_meth(void)
{
#ifdef KAE_BORINGSSL
	return NULL;
#endif

#if defined(KAE_GMSSL) || defined(KAE_920LITE)
    const EVP_PKEY_METHOD *def_rsa = EVP_PKEY_meth_find(EVP_PKEY_RSA);
#else
	const EVP_PKEY_METHOD *def_rsa = EVP_PKEY_meth_get0(RSAPKEYMETH_IDX);
#endif
	if (g_hpre_pkey_meth == NULL) {
		g_hpre_pkey_meth = EVP_PKEY_meth_new(EVP_PKEY_RSA, EVP_PKEY_FLAG_AUTOARGLEN);
		if (g_hpre_pkey_meth == NULL) {
			US_ERR("failed to new pkey meth");
			return NULL;
		}

        EVP_PKEY_meth_copy(g_hpre_pkey_meth, def_rsa);
    }
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
    EVP_PKEY_meth_set_ctrl(g_hpre_pkey_meth, hpre_rsa_ctrl, hpre_rsa_ctrl_str);
#endif
#ifdef KAE_GMSSL
    EVP_PKEY_meth_set_encrypt(g_hpre_pkey_meth, 0, hpre_evp_encrypt);
    EVP_PKEY_meth_set_decrypt(g_hpre_pkey_meth, 0, hpre_evp_decrypt);
    EVP_PKEY_meth_set_sign(g_hpre_pkey_meth, 0, hpre_evp_sign);
    EVP_PKEY_meth_set_verify(g_hpre_pkey_meth, 0, hpre_evp_verify);
#endif

	return g_hpre_pkey_meth;
}

void hpre_destroy(void)
{
	hpre_free_rsa_methods();
}

#ifdef KAE_GMSSL
/*
 * Description: Update RsaMethod (not generated by the hardware engine for incoming rsa keys)
 * @param rsa_default ctx incoming RSA key
 * @return RSA* RSA key with hardware method
 * note:The RSA_set_method is not directly used here because rsa_default may be referenced elsewhere.
 * Set will call free and then init causes failure
 */
static RSA *change_rsa_method(RSA *rsa_default)
{
    RSA_METHOD* hw_rsa = hpre_get_rsa_methods();
    RSA *rsa = RSA_new();

    const BIGNUM *e, *p, *q, *n, *d, *dmp1, *dmq1, *iqmp;
    BIGNUM *e1, *p1, *q1, *n1, *d1, *dmp11, *dmq11, *iqmp1;
    RSA_get0_key(rsa_default, &n, &e, &d);
    RSA_get0_factors(rsa_default, &p, &q);
    RSA_get0_crt_params(rsa_default, &dmp1, &dmq1, &iqmp);
    e1 = BN_dup(e);
    p1 = BN_dup(p);
    q1 = BN_dup(q);
    n1 = BN_dup(n);
    d1 = BN_dup(d);
    dmp11 = BN_dup(dmp1);
    dmq11 = BN_dup(dmq1);
    iqmp1 = BN_dup(iqmp);
    if (rsa != NULL) {
        RSA_set_method(rsa, hw_rsa);
        RSA_set0_key(rsa, n1, e1, d1);
        RSA_set0_factors(rsa, p1, q1);
        RSA_set0_crt_params(rsa, dmp11, dmq11, iqmp1);
        return rsa;
    } else {
        KAEerr(KAE_F_CHANGRSAMETHOD, KAE_R_MALLOC_FAILURE);
        US_ERR("changRsaMethod failed.");
        return (RSA *)NULL;
    }
}

static int hpre_evp_encrypt(EVP_PKEY_CTX *ctx, unsigned char *sig,
                            size_t *siglen, const unsigned char *tbs, size_t tbslen)
{
    int (*pencryptfn)(EVP_PKEY_CTX *, unsigned char *,
                      size_t *, const unsigned char *, size_t);
    EVP_PKEY *pk = EVP_PKEY_CTX_get0_pkey(ctx);
    RSA *rsa_default = EVP_PKEY_get1_RSA(pk);
    RSA *rsa = change_rsa_method(rsa_default);
    EVP_PKEY_set1_RSA(pk, rsa);
    EVP_PKEY_METHOD *def_rsa_meth = (EVP_PKEY_METHOD *)EVP_PKEY_meth_find(EVP_PKEY_RSA);
    EVP_PKEY_meth_get_encrypt (def_rsa_meth, (int(**)(EVP_PKEY_CTX *))NULL, &pencryptfn);
    int ret = pencryptfn(ctx, sig, siglen, tbs, tbslen);
    EVP_PKEY_assign_RSA(pk, rsa_default);

    RSA_free(rsa);

    return ret;
}

static int hpre_evp_decrypt(EVP_PKEY_CTX *ctx, unsigned char *out,
                            size_t *outlen, const unsigned char *in, size_t inlen)
{
    int (*pdecrypt)(EVP_PKEY_CTX *, unsigned char *,
                    size_t *, const unsigned char *, size_t);
    EVP_PKEY *pk = EVP_PKEY_CTX_get0_pkey(ctx);
    RSA *rsa_default = EVP_PKEY_get1_RSA(pk);
    RSA *rsa = change_rsa_method(rsa_default);
    EVP_PKEY_set1_RSA(pk, rsa);
    EVP_PKEY_METHOD *def_rsa_meth =(EVP_PKEY_METHOD *)EVP_PKEY_meth_find(EVP_PKEY_RSA);
    EVP_PKEY_meth_get_decrypt (def_rsa_meth, (int(**)(EVP_PKEY_CTX *))NULL, &pdecrypt);
    int ret = pdecrypt(ctx, out, outlen, in, inlen);
    EVP_PKEY_assign_RSA(pk, rsa_default);
    RSA_free(rsa);
    return ret;
}
static int hpre_evp_sign(EVP_PKEY_CTX *ctx, unsigned char *sig, size_t *siglen,
                         const unsigned char *tbs, size_t tbslen)
{
    int (*psign)(EVP_PKEY_CTX *, unsigned char *, size_t *,
                 const unsigned char *, size_t);
    EVP_PKEY *pk = EVP_PKEY_CTX_get0_pkey(ctx);
    RSA *rsa_default = EVP_PKEY_get1_RSA(pk);
    RSA *rsa = change_rsa_method(rsa_default);
    EVP_PKEY_set1_RSA(pk, rsa);
    EVP_PKEY_METHOD *def_rsa_meth = (EVP_PKEY_METHOD *)EVP_PKEY_meth_find(EVP_PKEY_RSA);
    EVP_PKEY_meth_get_sign (def_rsa_meth, (int(**)(EVP_PKEY_CTX *))NULL, &psign);
    int ret = psign(ctx, sig, siglen, tbs, tbslen);
    EVP_PKEY_assign_RSA(pk, rsa_default);
    RSA_free(rsa);
    return ret;
}
static int hpre_evp_verify(EVP_PKEY_CTX *ctx, const unsigned char *sig, size_t siglen,
                           const unsigned char *tbs, size_t tbslen)
{
    int (*pverify)(EVP_PKEY_CTX *, const unsigned char *,
                   size_t, const unsigned char *, size_t);
    EVP_PKEY *pk = EVP_PKEY_CTX_get0_pkey(ctx);
    RSA *rsa_default = EVP_PKEY_get1_RSA(pk);
    RSA *rsa = change_rsa_method(rsa_default);
    EVP_PKEY_set1_RSA(pk, rsa);
    EVP_PKEY_METHOD *def_rsa_meth = (EVP_PKEY_METHOD *)EVP_PKEY_meth_find(EVP_PKEY_RSA);
    EVP_PKEY_meth_get_verify (def_rsa_meth, (int(**)(EVP_PKEY_CTX *))NULL, &pverify);
    int ret = pverify(ctx, sig, siglen, tbs, tbslen);
    EVP_PKEY_assign_RSA(pk, rsa_default);
    RSA_free(rsa);
    return ret;
}
#endif

#ifdef KAE_920LITE
static const int g_pkey_method_types[] = {EVP_PKEY_RSA, EVP_PKEY_SM2, EVP_PKEY_HMAC, EVP_PKEY_EC};
#elif !defined(KAE_BORINGSSL)
#ifndef KAE_GMSSL
static const int g_pkey_method_types[] = {EVP_PKEY_RSA, EVP_PKEY_DH, EVP_PKEY_DHX, EVP_PKEY_SM2};
#else
static const int g_pkey_method_types[] = {EVP_PKEY_RSA, EVP_PKEY_DH, EVP_PKEY_DHX};
#endif 

#else
static const int g_pkey_method_types[] = {EVP_PKEY_RSA};
#endif

static int hpre_check_meth_args(EVP_PKEY_METHOD **pmeth,
		const int **pnids, int nid)
{
	if ((pnids == NULL) && ((pmeth == NULL) || (nid < 0))) {
		if (pmeth != NULL)
			*pmeth = NULL;
		return 0;
	}

	if (pmeth == NULL && pnids != NULL) {
		*pnids = g_pkey_method_types;
		return BLOCKSIZES_OF(g_pkey_method_types);
	}
	if (pmeth == NULL)
		return 0;

	return -1;
}

static int sm2_pkey_soft = 0;

void set_sm2_pkey_soft()
{
	sm2_pkey_soft = 1;
}

int hpre_pkey_meths(ENGINE *e, EVP_PKEY_METHOD **pmeth,
		const int **pnids, int nid)
{
	int ret = hpre_check_meth_args(pmeth, pnids, nid);

	if (ret != -1)
		return ret;

	switch (nid) {
	case EVP_PKEY_RSA:
		*pmeth = get_rsa_pkey_meth();
		break;
#ifndef KAE_BORINGSSL
#ifdef KAE_920LITE
	case EVP_PKEY_EC:
		*pmeth = hpre_ecdsa_pkey_meth();
		break;
	case EVP_PKEY_HMAC:
		*pmeth = sec_get_hmac_method();
		break;
#else
	case EVP_PKEY_DH:
		*pmeth = get_dh_pkey_meth();
		break;
	case EVP_PKEY_DHX:
		*pmeth = (EVP_PKEY_METHOD *)EVP_PKEY_meth_find(EVP_PKEY_DHX);
		break;
#endif
#ifndef KAE_GMSSL
	case EVP_PKEY_SM2:
		if (!sm2_pkey_soft) {
			*pmeth = get_sm2_pkey_meth();
		} else {
			*pmeth = (EVP_PKEY_METHOD *)EVP_PKEY_meth_find(EVP_PKEY_SM2);
		}
		break;
#endif
#endif
	default:
		*pmeth = NULL;
		break;
	}

	return (*pmeth != NULL);
}

//lint -save -e506
#undef GOTOEND_IF
#define GOTOEND_IF(cond, mesg, f, r) \
	do { \
		if (cond) { \
			KAEerr(f, r); \
			US_ERR(mesg); \
			ret = HPRE_CRYPTO_FAIL; \
			rsa_soft_mark = 1; \
			goto end;\
		} \
	} while (0)


static int hpre_rsa_check(const int flen, const BIGNUM *n, const BIGNUM *e,
		int *num_bytes, RSA *rsa)
{
	int key_bits;

	if (n == NULL || e == NULL)
		return HPRE_CRYPTO_FAIL;

	if (check_pubkey_param(n, e) != HPRE_CRYPTO_SUCC)
		return HPRE_CRYPTO_FAIL;

	*num_bytes = BN_num_bytes(n);
	if (flen > *num_bytes) {
		KAEerr(KAE_F_HPRE_RSA_PUBDEC, KAE_R_DATA_GREATER_THEN_MOD_LEN);
		US_WARN("data length is large than num bytes of rsa->n");
		return HPRE_CRYPTO_FAIL;
	}

	key_bits = RSA_bits(rsa);
	if (!check_bit_useful(key_bits)) {
		US_WARN("op sizes not supported by hpre engine then back to soft!");
		return HPRE_CRYPTO_FAIL;
	}

	return HPRE_CRYPTO_SUCC;
}

static int hpre_rsa_prepare_opdata(const BIGNUM *n, int flen,
		const unsigned char *from,
		BN_CTX **bn_ctx,
		BIGNUM **bn_ret, BIGNUM **f_ret)
{
	BN_CTX *bn_ctx_tmp;
	BIGNUM *bn_ret_tmp = NULL;
	BIGNUM *f = NULL;

	bn_ctx_tmp = BN_CTX_new();
	if (bn_ctx_tmp == NULL) {
		KAEerr(KAE_F_HPRE_RSA_PUBDEC, KAE_R_MALLOC_FAILURE);
		US_ERR("fail to new BN_CTX.");
		return HPRE_CRYPTO_SOFT;
	}

	BN_CTX_start(bn_ctx_tmp);
	bn_ret_tmp = BN_CTX_get(bn_ctx_tmp);
	f = BN_CTX_get(bn_ctx_tmp);
	if (bn_ret_tmp == NULL || f == NULL) {
		KAEerr(KAE_F_HPRE_RSA_PUBDEC, KAE_R_MALLOC_FAILURE);
		US_ERR("fail to get BN_CTX.");
		return HPRE_CRYPTO_SOFT;
	}

	if (BN_bin2bn(from, flen, f) == NULL) {
		KAEerr(KAE_F_HPRE_RSA_PUBDEC, KAE_R_ERR_LIB_BN);
		US_ERR("fail to bin2bn");
		return HPRE_CRYPTO_SOFT;
	}

	if (BN_ucmp(f, n) >= 0) {
		KAEerr(KAE_F_HPRE_RSA_PUBDEC, KAE_R_DATA_TOO_LARGE_FOR_MODULUS);
		US_ERR("data is too large");
		return HPRE_CRYPTO_SOFT;
	}
	*bn_ctx = bn_ctx_tmp;
	*bn_ret = bn_ret_tmp;
	*f_ret = f;
	return HPRE_CRYPTO_SUCC;
}

static int hpre_rsa_prepare_buffers(hpre_engine_ctx_t *eng_ctx,
				    const unsigned char *input, size_t len)
{
	struct wcrypto_rsa_op_data *op = &eng_ctx->opdata;
	void *pool = eng_ctx->rsa_setup.br.usr;
	size_t size = eng_ctx->priv_ctx.key_size;

	/* The libwd pool is opaque. RSA input and output each need one modulus. */
	if (len > size)
		return HPRE_CRYPTO_FAIL;
	op->in = eng_ctx->rsa_setup.br.alloc(pool, size);
	if (!op->in)
		return HPRE_CRYPTO_FAIL;
	op->out = eng_ctx->rsa_setup.br.alloc(pool, size);
	if (!op->out)
		return HPRE_CRYPTO_FAIL; /* hpre_free_eng_ctx releases op->in. */

	op->in_bytes = size;
	if (len < size)
		kae_memset(op->in, 0, size - len);
	kae_memcpy((unsigned char *)op->in + (size - len), input, len);
	return HPRE_CRYPTO_SUCC;
}

static int hpre_rsa_public_encrypt(int flen, const unsigned char *from,
		unsigned char *to, RSA *rsa, int padding)
{
	int rsa_soft_mark = 0;
	const BIGNUM *n = NULL;
	const BIGNUM *e = NULL;
	const BIGNUM *d = NULL;
	BIGNUM *ret_bn  = NULL;
	hpre_engine_ctx_t *eng_ctx = NULL;
	unsigned char *in_buf = NULL;
	BN_CTX *bn_ctx = NULL;
	int num_bytes = 0;
	int key_bits;
	int ret;

    if (!to)
		return RSA_size(rsa);

	if (hpre_rsa_check_para(flen, from, to, rsa) != HPRE_CRYPTO_SUCC)
		return HPRE_CRYPTO_FAIL;

	key_bits = RSA_bits(rsa);
	if (!check_bit_useful(key_bits)) {
		US_WARN("op sizes not supported by hpre engine then back to soft!");
		return hpre_rsa_soft_calc(flen, from, to, rsa, padding, PUB_ENC);
	}

	eng_ctx = hpre_get_eng_ctx(rsa, 0, 0);
	if (eng_ctx == NULL) {
		US_WARN("get eng ctx fail then switch to soft!");
		rsa_soft_mark = 1;
		goto end_soft;
	}

	RSA_get0_key(rsa, &n, &e, &d);
	ret = check_pubkey_param(n, e);
	GOTOEND_IF(ret != HPRE_CRYPTO_SUCC, "check public key fail",
			KAE_F_HPRE_RSA_PUBENC, KAE_R_PUBLIC_KEY_INVALID);

	bn_ctx = BN_CTX_new();

	GOTOEND_IF(bn_ctx == NULL, "bn_ctx MALLOC FAILED!",
			KAE_F_HPRE_RSA_PUBENC, KAE_R_MALLOC_FAILURE);
	BN_CTX_start(bn_ctx);
	ret_bn = BN_CTX_get(bn_ctx);
	num_bytes = BN_num_bytes(n);
	in_buf = (unsigned char *)OPENSSL_malloc(num_bytes);

	GOTOEND_IF(ret_bn == NULL || in_buf == NULL, "PUBLIC_ENCRYPT RSA MALLOC FAILED!",
			KAE_F_HPRE_RSA_PUBENC, KAE_R_MALLOC_FAILURE);

	ret = hpre_rsa_padding(flen, from, in_buf, num_bytes, padding, PUB_ENC);
	GOTOEND_IF(ret == HPRE_CRYPTO_FAIL, "RSA PADDING FAILED",
			KAE_F_HPRE_RSA_PUBENC, KAE_R_RSA_PADDING_FAILURE);

	hpre_rsa_fill_pubkey(e, n, eng_ctx);
	eng_ctx->opdata.op_type = WCRYPTO_RSA_VERIFY;
	if (!hpre_rsa_prepare_buffers(eng_ctx, in_buf, num_bytes)) {
		rsa_soft_mark = 1;
		goto end;
	}

	ret = hpre_rsa_crypto(eng_ctx, &eng_ctx->opdata);
	GOTOEND_IF(ret == HPRE_CRYPTO_FAIL, "hpre rsa pub encrypt failed!",
			KAE_F_HPRE_RSA_PUBENC, KAE_R_PUBLIC_ENCRYPTO_FAILURE);

	BN_bin2bn((const unsigned char *)eng_ctx->opdata.out, eng_ctx->opdata.out_bytes, ret_bn);
	ret = BN_bn2binpad(ret_bn, to, num_bytes);

	US_DEBUG("hpre rsa public encrypt success!");

end:
	hpre_free_bn_ctx_buf(bn_ctx, in_buf, num_bytes);
	hpre_free_eng_ctx(eng_ctx);

end_soft:
	if (rsa_soft_mark == 1)
		ret = hpre_rsa_soft_calc(flen, from, to, rsa, padding, PUB_ENC);

	return ret;
}

static int hpre_rsa_private_encrypt(int flen, const unsigned char *from,
		unsigned char *to, RSA *rsa, int padding)
{
	int ret = HPRE_CRYPTO_FAIL;
	int rsa_soft_mark = 0;
	hpre_engine_ctx_t *eng_ctx = NULL;
	BIGNUM *f = (BIGNUM *)NULL;
	BIGNUM *bn_ret = (BIGNUM *)NULL;
	BIGNUM *res = (BIGNUM *)NULL;
	const BIGNUM *n = (const BIGNUM *)NULL;
	const BIGNUM *e = (const BIGNUM *)NULL;
	const BIGNUM *d = (const BIGNUM *)NULL;
	const BIGNUM *p = (const BIGNUM *)NULL;
	const BIGNUM *q = (const BIGNUM *)NULL;
	const BIGNUM *dmp1 = (const BIGNUM *)NULL;
	const BIGNUM *dmq1 = (const BIGNUM *)NULL;
	const BIGNUM *iqmp = (const BIGNUM *)NULL;
	unsigned char *in_buf = (unsigned char *)NULL;
	int num_bytes = 0;
	int key_bits;
	int version;

	if (hpre_rsa_check_para(flen, from, to, rsa) != HPRE_CRYPTO_SUCC)
		return HPRE_CRYPTO_FAIL;

	key_bits = RSA_bits(rsa);
	if (!check_bit_useful(key_bits)) {
		US_WARN("op sizes not supported by hpre engine then back to soft!");
		return hpre_rsa_soft_calc(flen, from, to, rsa, padding, PRI_ENC);
	}

	eng_ctx = hpre_get_eng_ctx(rsa, 0, 0);
	if (eng_ctx == NULL) {
		US_WARN("get eng ctx fail then switch to soft!");
		rsa_soft_mark = 1;
		goto end_soft;
	}

	BN_CTX *bn_ctx = BN_CTX_new();

	GOTOEND_IF(bn_ctx == NULL, "PRI_ENC MALLOC_FAILURE ",
			KAE_F_HPRE_RSA_PRIENC, KAE_R_MALLOC_FAILURE);

	BN_CTX_start(bn_ctx);
	f = BN_CTX_get(bn_ctx);
	bn_ret = BN_CTX_get(bn_ctx);
	RSA_get0_factors(rsa, &p, &q);
	RSA_get0_crt_params(rsa, &dmp1, &dmq1, &iqmp);
#ifdef KAE_GMSSL
    version = 0;
#else
	version = RSA_get_version(rsa);
#endif

	RSA_get0_key(rsa, &n, &e, &d);
	num_bytes = BN_num_bytes(n);

	in_buf = (unsigned char *)OPENSSL_malloc(num_bytes);
	GOTOEND_IF(bn_ret == NULL || in_buf == NULL, "OpenSSL malloc failure",
			KAE_F_HPRE_RSA_PRIENC, KAE_R_MALLOC_FAILURE);

	ret = hpre_rsa_padding(flen, from, in_buf, num_bytes, padding, PRI_ENC);
	GOTOEND_IF(ret == HPRE_CRYPTO_FAIL, "RSA PADDING FAILED!",
			KAE_F_HPRE_RSA_PRIENC, KAE_R_RSA_PADDING_FAILURE);

	GOTOEND_IF(BN_bin2bn(in_buf, num_bytes, f) == NULL, "BN_bin2bn failure",
			KAE_F_HPRE_RSA_PRIENC, KAE_R_ERR_LIB_BN);

	ret = BN_ucmp(f, n);
	GOTOEND_IF(ret >= 0, "RSA PADDING FAILED!",
			KAE_F_HPRE_RSA_PRIENC, KAE_R_DATA_TOO_LARGE_FOR_MODULUS);

	hpre_rsa_fill_pubkey(e, n, eng_ctx);
	hpre_rsa_fill_prikey(rsa, eng_ctx, version, p, q, dmp1, dmq1, iqmp);

	eng_ctx->opdata.op_type = WCRYPTO_RSA_SIGN;
	if (!hpre_rsa_prepare_buffers(eng_ctx, in_buf, num_bytes)) {
		rsa_soft_mark = 1;
		goto end;
	}

	ret = hpre_rsa_crypto(eng_ctx, &eng_ctx->opdata);
	if (ret == HPRE_CRYPTO_FAIL) {
		US_WARN("hpre rsa priv encrypt failed!");
		rsa_soft_mark = 1;
		goto end;
	}

	BN_bin2bn((const unsigned char *)eng_ctx->opdata.out, eng_ctx->opdata.out_bytes, bn_ret);

	if (hpre_get_prienc_res(padding, f, n, bn_ret, &res) == HPRE_CRYPTO_FAIL)
		goto end;

	ret = BN_bn2binpad(res, to, num_bytes);

	US_DEBUG("hpre rsa priv encrypt success!");

end:
	hpre_free_bn_ctx_buf(bn_ctx, in_buf, num_bytes);
	hpre_free_eng_ctx(eng_ctx);

end_soft:
	if (rsa_soft_mark == 1)
		ret = hpre_rsa_soft_calc(flen, from, to, rsa, padding, PRI_ENC);

	return ret;
}

#ifdef KAE_920LITE
/* Prepare e in ordinary memory. With a full-width exponent the v1 driver
 * can skip probing and shifting bytes in the DMA key slot at submission. */
static int hpre_rsa_fill_verify_key(hpre_engine_ctx_t *eng_ctx, const BIGNUM *e,
		const BIGNUM *n, unsigned char *buf, int width)
{
	struct wcrypto_rsa_pubkey *pubkey = NULL;
	struct wd_dtb *wd_e = NULL, *wd_n = NULL;

	wcrypto_get_rsa_pubkey(eng_ctx->ctx, &pubkey);
	if (!pubkey)
		return HPRE_CRYPTO_FAIL;
	wcrypto_get_rsa_pubkey_params(pubkey, &wd_e, &wd_n);
	if (!wd_e || !wd_n || !wd_e->data || !wd_n->data ||
	    wd_e->bsize != (unsigned int)width || wd_n->bsize != (unsigned int)width)
		return HPRE_CRYPTO_FAIL;

	if (BN_bn2binpad(e, buf, width) != width ||
	    BN_bn2bin(n, (unsigned char *)wd_n->data) != width)
		return HPRE_CRYPTO_FAIL;
	kae_memcpy(wd_e->data, buf, width);
	wd_e->dsize = width;
	wd_n->dsize = width;
	eng_ctx->priv_ctx.is_pubkey_ready = ISSET;
	return HPRE_CRYPTO_SUCC;
}
#endif

static int hpre_rsa_public_decrypt(int flen, const unsigned char *from,
		unsigned char *to, RSA *rsa, int padding)
{
	hpre_engine_ctx_t *eng_ctx = NULL;
	BIGNUM *bn_ret = NULL;
	BIGNUM *f = NULL;
	BN_CTX *bn_ctx = NULL;
	const BIGNUM *n = NULL;
	const BIGNUM *e = NULL;
	const BIGNUM *d = NULL;
	int num_bytes = 0;
	int rsa_soft_mark = 0;
	unsigned char *buf = NULL;
	int ret, len;

	if (hpre_rsa_check_para(flen, from, to, rsa) != HPRE_CRYPTO_SUCC)
		return HPRE_CRYPTO_FAIL;

	RSA_get0_key(rsa, &n, &e, &d);
	ret = hpre_rsa_check(flen, n, e, &num_bytes, rsa);
	if (ret == HPRE_CRYPTO_FAIL) {
		rsa_soft_mark = 1;
		goto end_soft;
	}

	eng_ctx = hpre_get_eng_ctx(rsa, 0, 0);
	if (eng_ctx == NULL) {
		US_WARN("get eng ctx fail then switch to soft!");
		rsa_soft_mark = 1;
		goto end_soft;
	}

	buf = (unsigned char *)OPENSSL_malloc(num_bytes);
	if (buf == NULL) {
		rsa_soft_mark = 1;
		goto end;
	}

	ret = hpre_rsa_prepare_opdata(n, flen, from, &bn_ctx, &bn_ret, &f);
	if (ret == HPRE_CRYPTO_SOFT) {
		rsa_soft_mark = 1;
		goto end;
	}

#ifdef KAE_920LITE
	if (padding == RSA_PKCS1_PADDING && flen == num_bytes &&
	    !BN_is_zero(e) && !BN_is_negative(e)) {
		if (!hpre_rsa_fill_verify_key(eng_ctx, e, n, buf, num_bytes)) {
			rsa_soft_mark = 1;
			goto end;
		}
	} else
#endif
		hpre_rsa_fill_pubkey(e, n, eng_ctx);
	eng_ctx->opdata.op_type = WCRYPTO_RSA_VERIFY;
	if (!hpre_rsa_prepare_buffers(eng_ctx, from, flen)) {
		rsa_soft_mark = 1;
		goto end;
	}

	ret = hpre_rsa_crypto(eng_ctx, &eng_ctx->opdata);
	GOTOEND_IF(ret == HPRE_CRYPTO_FAIL, "hpre rsa pub decrypt failed!",
			KAE_F_HPRE_RSA_PUBDEC, KAE_R_PUBLIC_DECRYPTO_FAILURE);

#ifdef KAE_920LITE
	if (!eng_ctx->opdata.out || !eng_ctx->opdata.out_bytes ||
	    eng_ctx->opdata.out_bytes > (unsigned int)num_bytes) {
		rsa_soft_mark = 1;
		goto end;
	}

	/* Read the fixed-width block once. Walking the DMA buffer in
	 * BN_bin2bn is expensive, and PKCS#1 needs the same bytes back. */
	if (padding == RSA_PKCS1_PADDING &&
	    eng_ctx->opdata.out_bytes == (unsigned int)num_bytes) {
		kae_memcpy(buf, eng_ctx->opdata.out, num_bytes);
		len = num_bytes;
	} else
#endif
	{
		BN_bin2bn(eng_ctx->opdata.out, eng_ctx->opdata.out_bytes, bn_ret);
		if (padding == RSA_X931_PADDING && (bn_get_words(bn_ret)[0] & 0xf) != 12) {
			GOTOEND_IF(!BN_sub(bn_ret, n, bn_ret), "BN_sub failed",
					KAE_F_HPRE_RSA_PUBDEC, KAE_R_ERR_LIB_BN);
		}
		len = BN_bn2binpad(bn_ret, buf, num_bytes);
	}
	ret = check_rsa_padding(to, num_bytes, buf, len, padding, PUB_DEC);
	if (ret == HPRE_CRYPTO_FAIL) {
		US_WARN("hpre rsa check padding failed.switch to soft");
		rsa_soft_mark = 1;
		goto end;
	}

	US_DEBUG("hpre rsa public decrypt success!");

end:
	hpre_free_bn_ctx_buf(bn_ctx, buf, num_bytes);
	hpre_free_eng_ctx(eng_ctx);

end_soft:
	if (rsa_soft_mark == 1)
		ret = hpre_rsa_soft_calc(flen, from, to, rsa, padding, PUB_DEC);

	return ret;
}

static int hpre_rsa_private_decrypt(int flen, const unsigned char *from,
		unsigned char *to, RSA *rsa, int padding)
{
	int ret = HPRE_CRYPTO_FAIL;
	const BIGNUM *n = (const BIGNUM *)NULL;
	const BIGNUM *e = (const BIGNUM *)NULL;
	const BIGNUM *d = (const BIGNUM *)NULL;
	const BIGNUM *p = (const BIGNUM *)NULL;
	const BIGNUM *q = (const BIGNUM *)NULL;
	const BIGNUM *dmp1 = (const BIGNUM *)NULL;
	const BIGNUM *dmq1 = (const BIGNUM *)NULL;
	const BIGNUM *iqmp = (const BIGNUM *)NULL;
	BIGNUM *f = (BIGNUM *)NULL;
	BIGNUM *bn_ret = (BIGNUM *)NULL;
	int len, num_bytes, key_bits, version;
	int rsa_soft_mark = 0;
	unsigned char *buf = (unsigned char *)NULL;
	BN_CTX *bn_ctx = NULL;

	if (!to)
		return RSA_size(rsa);
        
	if (hpre_rsa_check_para(flen, from, to, rsa) != HPRE_CRYPTO_SUCC)
		return HPRE_CRYPTO_FAIL;

	RSA_get0_key(rsa, &n, &e, &d);
	num_bytes = BN_num_bytes(n);
	if (flen > num_bytes) {
		KAEerr(KAE_F_HPRE_RSA_PRIDEC, KAE_R_DATA_GREATER_THEN_MOD_LEN);
		US_ERR("PRIVATE_DECRYPT DATA_GREATER_THAN_MOD_LEN");
		return HPRE_CRYPTO_FAIL;
	}

	key_bits = RSA_bits(rsa);
	if (!check_bit_useful(key_bits)) {
		US_WARN("op sizes not supported by hpre engine then back to soft!");
		return hpre_rsa_soft_calc(flen, from, to, rsa, padding, PRI_DEC);
	}

	hpre_engine_ctx_t *eng_ctx = hpre_get_eng_ctx(rsa, 0, 0);

	if (eng_ctx == NULL) {
		US_WARN("get eng ctx fail then switch to soft!");
		rsa_soft_mark = 1;
		goto end_soft;
	}

	bn_ctx = BN_CTX_new();
	GOTOEND_IF(bn_ctx == NULL, "bn_ctx MALLOC FAILED!",
			KAE_F_HPRE_RSA_PRIDEC, KAE_R_ERR_LIB_BN);

	BN_CTX_start(bn_ctx);
	f = BN_CTX_get(bn_ctx);
	bn_ret = BN_CTX_get(bn_ctx);
	RSA_get0_factors(rsa, &p, &q);
	RSA_get0_crt_params(rsa, &dmp1, &dmq1, &iqmp);
#ifdef KAE_GMSSL
    version = 0;
#else
	version = RSA_get_version(rsa);
#endif
	buf = (unsigned char *)OPENSSL_malloc(num_bytes);
	GOTOEND_IF(bn_ret == NULL || buf == NULL, "PRIVATE_DECRYPT ERR_R_MALLOC_FAILURE",
			KAE_F_HPRE_RSA_PRIDEC,  KAE_R_MALLOC_FAILURE);

	GOTOEND_IF(BN_bin2bn(from, (int) flen, f) == NULL, "BN_bin2bn failure",
			KAE_F_HPRE_RSA_PRIDEC, KAE_R_ERR_LIB_BN);

	GOTOEND_IF(BN_ucmp(f, n) >= 0, "PRIVATE_DECRYPT, RSA_R_DATA_TOO_LARGE_FOR_MODULUS",
			KAE_F_HPRE_RSA_PRIDEC, KAE_R_DATA_TOO_LARGE_FOR_MODULUS);

	hpre_rsa_fill_pubkey(e, n, eng_ctx);
	hpre_rsa_fill_prikey(rsa, eng_ctx, version, p, q, dmp1, dmq1, iqmp);

	eng_ctx->opdata.op_type = WCRYPTO_RSA_SIGN;
	if (!hpre_rsa_prepare_buffers(eng_ctx, from, flen)) {
		rsa_soft_mark = 1;
		goto end;
	}

	ret = hpre_rsa_crypto(eng_ctx, &eng_ctx->opdata);
	if (ret == HPRE_CRYPTO_FAIL) {
		US_WARN("hpre rsa priv decrypt failed.switch to soft");
		rsa_soft_mark = 1;
		goto end;
	}

	BN_bin2bn((const unsigned char *)eng_ctx->opdata.out, eng_ctx->opdata.out_bytes, bn_ret);
	len = BN_bn2binpad(bn_ret, buf, num_bytes);
	ret = check_rsa_padding(to, num_bytes, buf, len, padding, PRI_DEC);
	if (ret == HPRE_CRYPTO_FAIL) {
		US_WARN("hpre rsa check padding failed.switch to soft");
		rsa_soft_mark = 1;
		goto end;
	}

	US_DEBUG("hpre rsa priv decrypt success!");

end:
	hpre_free_bn_ctx_buf(bn_ctx, buf, num_bytes);
	hpre_free_eng_ctx(eng_ctx);

end_soft:
	if (rsa_soft_mark == 1)
		ret = hpre_rsa_soft_calc(flen, from, to, rsa, padding, PRI_DEC);
	return ret;
}

static int hpre_rsa_keygen(RSA *rsa, int bits, BIGNUM *e, BN_GENCB *cb)
{
	int ret = HPRE_CRYPTO_FAIL;
	int rsa_soft_mark = 0;
	struct wcrypto_rsa_pubkey *pubkey = NULL;
	struct wcrypto_rsa_prikey *prikey = NULL;
	struct wd_dtb *wd_e = NULL;
	struct wd_dtb *wd_p = NULL;
	struct wd_dtb *wd_q = NULL;

	if (bits < RSA_MIN_MODULUS_BITS) {
		KAEerr(KAE_F_HPRE_RSA_KEYGEN, KAE_R_RSA_KEY_SIZE_TOO_SMALL);
		US_ERR("RSA_BUILTIN_KEYGEN RSA_R_KEY_SIZE_TOO_SMALL");
		return HPRE_CRYPTO_FAIL;
	}

	if (!check_bit_useful(bits)) {
		US_WARN("op sizes not supported by hpre engine then back to soft!");
		return hpre_rsa_soft_genkey(rsa, bits, e, cb);
	}

	hpre_engine_ctx_t *eng_ctx = hpre_get_eng_ctx(rsa, bits, 1);

	if (eng_ctx == NULL) {
		US_WARN("get eng ctx fail then switch to soft!");
		rsa_soft_mark = 1;
		goto end_soft;
	}

	BIGNUM *e_value = BN_new();
	BIGNUM *p = BN_new();
	BIGNUM *q = BN_new();

	GOTOEND_IF(e_value == NULL || p == NULL || q == NULL, "e_value or p or q MALLOC FAILED.",
			KAE_F_HPRE_RSA_KEYGEN, KAE_R_ERR_LIB_BN);
	GOTOEND_IF(hpre_rsa_primegen(bits, e, p, q, cb) == OPENSSL_FAIL, "hisi_rsa_primegen failed",
			KAE_F_HPRE_RSA_KEYGEN, KAE_R_GET_PRIMEKEY_FAILURE);
	GOTOEND_IF(BN_copy(e_value, e) == NULL, "copy e failed",
			KAE_F_HPRE_RSA_KEYGEN, KAE_R_ERR_LIB_BN);

	wcrypto_get_rsa_pubkey(eng_ctx->ctx, &pubkey);
	wcrypto_get_rsa_pubkey_params(pubkey, &wd_e, NULL);
	wd_e->dsize = BN_bn2bin(e_value, (unsigned char *)wd_e->data);
	wcrypto_get_rsa_prikey(eng_ctx->ctx, &prikey);
	wcrypto_get_rsa_crt_prikey_params(prikey, NULL, NULL, NULL, &wd_q, &wd_p);
	wd_q->dsize = BN_bn2bin(q, (unsigned char *)wd_q->data);
	wd_p->dsize = BN_bn2bin(p, (unsigned char *)wd_p->data);

	eng_ctx->opdata.in_bytes = eng_ctx->priv_ctx.key_size;
	eng_ctx->opdata.op_type = WCRYPTO_RSA_GENKEY;
	ret = hpre_fill_keygen_opdata(eng_ctx->ctx, &eng_ctx->opdata);
	if (ret != KAE_SUCCESS) {
		US_WARN("hpre_fill_keygen_opdata failed");
		rsa_soft_mark = 1;
		goto end;
	}
	ret = hpre_rsa_sync(eng_ctx->ctx, &eng_ctx->opdata);
	if (ret == HPRE_CRYPTO_FAIL) {
		US_WARN("hpre generate rsa key failed.switch to soft");
		rsa_soft_mark = 1;
		goto end;
	}
	ret = hpre_rsa_get_keygen_param(&eng_ctx->opdata, eng_ctx->ctx, rsa,
			e_value, p, q);

	US_DEBUG("hpre rsa keygen success!");

end:
	hpre_free_eng_ctx(eng_ctx);

end_soft:
	if (rsa_soft_mark == 1)
		ret = hpre_rsa_soft_genkey(rsa, bits, e, cb);
	return ret;
}

static int hpre_rsa_mod_exp(BIGNUM *r0, const BIGNUM *I, RSA *rsa, BN_CTX *ctx)
{
	US_DEBUG("- Started\n");
	return RSA_meth_get_mod_exp(RSA_PKCS1_OpenSSL())
		(r0, I, rsa, ctx);
}

static int hpre_bn_mod_exp(BIGNUM *r, const BIGNUM *a, const BIGNUM *p,
		const BIGNUM *m, BN_CTX *ctx, BN_MONT_CTX *m_ctx)
{
	US_DEBUG("- Started\n");
	return RSA_meth_get_bn_mod_exp(RSA_PKCS1_OpenSSL())
		(r, a, p, m, ctx, m_ctx);
}

bool hpre_bssl_init_flag = false;

void hpre_bssl_set_wd_init_flag()
{
	hpre_bssl_init_flag = true;
}

void hpre_bssl_unset_wd_init_flag()
{
	hpre_bssl_init_flag = false;
}

/* Referred to boringssl/crypto/fipsmodule/rsa/rsa_impl.c*/
int hpre_rsa_bssl_private_encrypt(RSA *rsa, size_t *out_len, uint8_t *out, size_t max_out,
                      const uint8_t *in, size_t in_len, int padding)
{
    int len = 0;
    const unsigned rsa_size = RSA_size(rsa);

	if (!hpre_bssl_init_flag) {
		wd_hpre_init_qnode_pool();
		hpre_bssl_set_wd_init_flag();
	}

    if (max_out < rsa_size) {
		US_DEBUG("hpre bssl sign: max_out < rsa_size. return");
        return 0;
    }

    len = hpre_rsa_private_encrypt(in_len, in, out, rsa, padding);
    if(0 >= len) {
        US_DEBUG("hpre bssl sign fail.");
        return 0;
    }

    *out_len = len;
	US_DEBUG("hpre bssl sign success.\n");
    return 1;
}

int hpre_rsa_bssl_private_decrypt(RSA *rsa, size_t *out_len, uint8_t *out,
                         size_t max_out, const uint8_t *in, size_t in_len,
                         int padding)
{
    int len = 0;
    const unsigned rsa_size = RSA_size(rsa);

	if (!hpre_bssl_init_flag) {
		wd_hpre_init_qnode_pool();
		hpre_bssl_set_wd_init_flag();
	}
    
    if (max_out < rsa_size) {
		US_DEBUG("hpre bssl priv dec: max_out < rsa_size. return");
        return 0;
    }

    if (in_len != rsa_size) {
		US_DEBUG("hpre bssl priv dec: in_len is not equal rsa_size");
        return 0;
    }

    len = hpre_rsa_private_decrypt(in_len, in, out, rsa, padding);
    if(0 >= len) {
        US_DEBUG("hpre bssl priv dec fail.");
        return 0;
    }

    *out_len = len;
	US_DEBUG("hpre bssl priv dec success.\n");
    return 1;
}
