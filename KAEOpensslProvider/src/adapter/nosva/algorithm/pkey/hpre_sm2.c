/*
 * Copyright 2020-2022 Huawei Technologies Co.,Ltd. All rights reserved.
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
 *
 */
#include <errno.h>
#include <limits.h>
#include <string.h>
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <uadk/v1/wd_ecc.h>

#include "hpre_sm2.h"
#include "../../async/async_check.h"
#include "../../async/async_event.h"
#include "../../async/async_task_queue.h"
#include "../../wdwarp/wd_queue_memory.h"
#include "../../../common/kae_log.h"

#define SM2_GET_RAND_MAX_CNT 100
#define MAX_SEND_TRY_CNTS 50

struct hpre_sm2_session {
    void *wd_ctx;
    KAE_QUEUE_DATA_NODE_S *queue;
    OSSL_LIB_CTX *libctx;
    EVP_MD *md;
    EC_KEY *key;
    const BIGNUM *order;
    BN_CTX *rand_ctx;
    int private_key_set;
    int public_key_set;
    int status;
};

KAE_QUEUE_POOL_HEAD_S *g_hpre_sm2_qnode_pool;

static int hpre_sm2_get_rand(char *out, size_t out_len, void *usr)
{
    HPRE_SM2_SESSION *session = usr;
    BIGNUM *k;
    int ret = -EINVAL;

    /* Keep DRBG's small AES operations out of the global KAE preference. */
    if (session->rand_ctx == NULL) {
        session->rand_ctx = BN_CTX_new_ex(session->libctx);
        if (session->rand_ctx == NULL)
            return -ENOMEM;
    }
    k = BN_new();
    if (k == NULL)
        return -ENOMEM;

    for (int i = 0; i < SM2_GET_RAND_MAX_CNT; i++) {
        if (!BN_priv_rand_range_ex(k, session->order, 0, session->rand_ctx))
            break;
        if (BN_is_zero(k))
            continue;
        if (BN_bn2binpad(k, (unsigned char *)out, (int)out_len) >= 0)
            ret = 0;
        break;
    }
    BN_clear_free(k);
    return ret;
}

static int hpre_sm2_compute_hash(const char *in, size_t in_len, char *out, size_t out_len, void *usr)
{
    const EVP_MD *md = usr;
    EVP_MD_CTX *hash = EVP_MD_CTX_new();
    int ok = hash != NULL && EVP_MD_get_size(md) > 0 && (size_t)EVP_MD_get_size(md) <= out_len &&
        EVP_DigestInit_ex(hash, md, NULL) && EVP_DigestUpdate(hash, in, in_len) &&
        EVP_DigestFinal_ex(hash, (unsigned char *)out, NULL);

    EVP_MD_CTX_free(hash);
    return ok ? 0 : -EINVAL;
}

static int hpre_sm2_hash_type(int nid)
{
    switch (nid) {
    case NID_sha1:
        return WCRYPTO_HASH_SHA1;
    case NID_sha224:
        return WCRYPTO_HASH_SHA224;
    case NID_sha256:
        return WCRYPTO_HASH_SHA256;
    case NID_sha384:
        return WCRYPTO_HASH_SHA384;
    case NID_sha512:
        return WCRYPTO_HASH_SHA512;
#ifndef KAE_TONGSUO
    case NID_md4:
        return WCRYPTO_HASH_MD4;
#endif
    case NID_md5:
        return WCRYPTO_HASH_MD5;
    case NID_sm3:
        return WCRYPTO_HASH_SM3;
    default:
        return -1;
    }
}

static void hpre_sm2_done(const void *message, void *tag)
{
    const struct wcrypto_ecc_msg *msg = message;
    HPRE_SM2_SESSION *session = tag;

    session->status = msg->result;
}

void hpre_sm2_session_free(HPRE_SM2_SESSION *session)
{
    if (session == NULL)
        return;
    if (session->wd_ctx != NULL)
        wcrypto_del_ecc_ctx(session->wd_ctx);
    /* The kae2 pool releases the node itself if it cannot cache it. */
    if (session->queue != NULL)
        (void)kae_put_node_to_pool(g_hpre_sm2_qnode_pool, session->queue);
    BN_CTX_free(session->rand_ctx);
    EVP_MD_free(session->md);
    EC_KEY_free(session->key);
    OPENSSL_clear_free(session, sizeof(*session));
}

HPRE_SM2_SESSION *hpre_sm2_session_new(OSSL_LIB_CTX *libctx, EVP_MD *md, EC_KEY *key)
{
    const EC_GROUP *group;
    struct wcrypto_ecc_ctx_setup setup = {0};
    HPRE_SM2_SESSION *session;
    int hash_type;

    if (libctx == NULL || md == NULL || key == NULL)
        return NULL;
    group = EC_KEY_get0_group(key);
    hash_type = hpre_sm2_hash_type(EVP_MD_get_type(md));
    if (group == NULL || EC_GROUP_get_curve_name(group) != NID_sm2 || hash_type < 0)
        return NULL;

    session = OPENSSL_zalloc(sizeof(*session));
    if (session == NULL)
        return NULL;
    if (!EVP_MD_up_ref(md))
        goto err;
    session->md = md;
    if (!EC_KEY_up_ref(key))
        goto err;
    session->key = key;
    session->order = EC_GROUP_get0_order(group);
    session->libctx = libctx;
    session->queue = kae_get_node_from_pool(g_hpre_sm2_qnode_pool);
    if (session->queue == NULL)
        goto err;

    setup.br.alloc = kae_wd_alloc_blk;
    setup.br.free = kae_wd_free_blk;
    setup.br.iova_map = kae_dma_map;
    setup.br.iova_unmap = kae_dma_unmap;
    setup.br.usr = session->queue->kae_queue_mem_pool;
    setup.key_bits = HPRE_SM2_KEY_BYTES * CHAR_BIT;
    setup.rand.cb = hpre_sm2_get_rand;
    setup.rand.usr = session;
    setup.hash.cb = hpre_sm2_compute_hash;
    setup.hash.type = hash_type;
    setup.hash.usr = session->md;
    setup.cb = hpre_sm2_done;
    session->wd_ctx = wcrypto_create_ecc_ctx(session->queue->kae_wd_queue, &setup);
    if (session->wd_ctx == NULL)
        goto err;

    return session;
err:
    hpre_sm2_session_free(session);
    return NULL;
}

static struct wd_dtb hpre_sm2_input(HPRE_SM2_BYTES buffer)
{
    return (struct wd_dtb){.data = (char *)buffer.data, .dsize = buffer.len, .bsize = buffer.len};
}

static HPRE_SM2_BYTES hpre_sm2_output(const struct wd_dtb *buffer)
{
    return (HPRE_SM2_BYTES){(const unsigned char *)buffer->data, buffer->dsize};
}

static int hpre_sm2_load_public_key(HPRE_SM2_SESSION *session)
{
    const EC_POINT *point = EC_KEY_get0_public_key(session->key);
    const EC_GROUP *group = EC_KEY_get0_group(session->key);
    unsigned char bin[1 + 2 * HPRE_SM2_KEY_BYTES];
    struct wcrypto_ecc_point pubkey;

    if (session->public_key_set)
        return 1;
    if (point == NULL ||
        EC_POINT_point2oct(group, point, POINT_CONVERSION_UNCOMPRESSED, bin, sizeof(bin), NULL) != sizeof(bin))
        return 0;

    pubkey.x = hpre_sm2_input((HPRE_SM2_BYTES){bin + 1, HPRE_SM2_KEY_BYTES});
    pubkey.y = hpre_sm2_input((HPRE_SM2_BYTES){bin + 1 + HPRE_SM2_KEY_BYTES, HPRE_SM2_KEY_BYTES});
    session->public_key_set = !wcrypto_set_ecc_pubkey(wcrypto_get_ecc_key(session->wd_ctx), &pubkey);
    return session->public_key_set;
}

static int hpre_sm2_load_private_key(HPRE_SM2_SESSION *session)
{
    const BIGNUM *key = EC_KEY_get0_private_key(session->key);
    unsigned char bin[HPRE_SM2_KEY_BYTES];
    struct wd_dtb prikey = hpre_sm2_input((HPRE_SM2_BYTES){bin, sizeof(bin)});

    if (session->private_key_set)
        return 1;
    if (key == NULL || BN_bn2binpad(key, bin, sizeof(bin)) != sizeof(bin))
        return 0;

    session->private_key_set = !wcrypto_set_ecc_prikey(wcrypto_get_ecc_key(session->wd_ctx), &prikey);
    OPENSSL_cleanse(bin, sizeof(bin));
    return session->private_key_set;
}

static int hpre_sm2_poll(void *arg)
{
    HPRE_SM2_SESSION *session = arg;
    int ret;

    do {
        ret = wcrypto_sm2_poll(session->queue->kae_wd_queue, 1);
    } while (ret == 0);
    return ret;
}

static int hpre_sm2_submit_async(HPRE_SM2_SESSION *session, struct wcrypto_ecc_op_data *request, op_done_t *op)
{
    for (int i = 0; i <= MAX_SEND_TRY_CNTS; i++) {
        int ret = wcrypto_do_sm2(session->wd_ctx, request, session);

        if (ret != -WD_EBUSY)
            return ret == WD_SUCCESS;
        if (!async_wake_job_v1(op->job, ASYNC_STATUS_EAGAIN) || !async_pause_job_v1(op->job, ASYNC_STATUS_EAGAIN))
            return 0;
    }
    return 0;
}

static int hpre_sm2_run(HPRE_SM2_SESSION *session, struct wcrypto_ecc_op_data *request)
{
    op_done_t op;
    int ret, ok = 0;

    async_init_op_done_v1(&op);
    if (op.job == NULL || !kae_is_async_enabled()) {
        async_cleanup_op_done_v1(&op);
        return wcrypto_do_sm2(session->wd_ctx, request, NULL) == WD_SUCCESS && request->status == 0;
    }

    if (!async_setup_async_event_notification_v1(0))
        goto done;
    session->status = -1;
    if (!hpre_sm2_submit_async(session, request, &op)) {
        (void)async_clear_async_event_notification_v1();
        goto done;
    }

    if (!async_add_poll_task_v1(session, &op, ASYNC_TASK_WD_ECC)) {
        /* An accepted request still owns the buffers. Poll its exclusive queue here. */
        ok = hpre_sm2_poll(session) > 0 && session->status == 0;
        (void)async_clear_async_event_notification_v1();
        goto done;
    }

    do {
        ret = async_pause_job_v1(op.job, ASYNC_STATUS_OK);
        if (ret == 0)
            kae_pthread_yield();
    } while (!op.flag || ASYNC_CHK_JOB_RESUMED_UNEXPECTEDLY(ret));
    ok = op.verifyRst > 0 && session->status == 0;
done:
    async_cleanup_op_done_v1(&op);
    return ok;
}

static void hpre_sm2_request_free(HPRE_SM2_SESSION *session, struct wcrypto_ecc_op_data *request)
{
    if (request->in != NULL)
        wcrypto_del_ecc_in(session->wd_ctx, request->in);
    if (request->out != NULL)
        wcrypto_del_ecc_out(session->wd_ctx, request->out);
}

int hpre_sm2_encrypt(HPRE_SM2_SESSION *session, HPRE_SM2_BYTES plaintext,
    hpre_sm2_ciphertext_cb *consume, void *arg)
{
    struct wcrypto_ecc_op_data request = {.op_type = WCRYPTO_SM2_ENCRYPT};
    struct wcrypto_ecc_point *c1 = NULL;
    struct wd_dtb *c2 = NULL, *c3 = NULL;
    struct wd_dtb input;
    int ok = 0;

    if (plaintext.len > UINT_MAX || !hpre_sm2_load_public_key(session))
        return 0;
    input = hpre_sm2_input(plaintext);
    request.out = wcrypto_new_sm2_enc_out(session->wd_ctx, input.dsize);
    if (request.out == NULL)
        return 0;
    request.in = wcrypto_new_sm2_enc_in(session->wd_ctx, NULL, &input);
    if (request.in == NULL || !hpre_sm2_run(session, &request))
        goto done;

    wcrypto_get_sm2_enc_out_params(request.out, &c1, &c2, &c3);
    if (c1 != NULL && c2 != NULL && c3 != NULL) {
        HPRE_SM2_CIPHERTEXT ciphertext = {
            .x = hpre_sm2_output(&c1->x),
            .y = hpre_sm2_output(&c1->y),
            .c2 = hpre_sm2_output(c2),
            .c3 = hpre_sm2_output(c3)
        };

        ok = consume(&ciphertext, arg);
    }
done:
    hpre_sm2_request_free(session, &request);
    return ok;
}

int hpre_sm2_decrypt(HPRE_SM2_SESSION *session, const HPRE_SM2_CIPHERTEXT *ciphertext,
    unsigned char *out, size_t outsize, size_t *outlen)
{
    struct wcrypto_ecc_op_data request = {.op_type = WCRYPTO_SM2_DECRYPT};
    struct wcrypto_ecc_point c1;
    struct wd_dtb c2, c3, *plaintext = NULL;
    int ok = 0;

    if (ciphertext->x.len > HPRE_SM2_KEY_BYTES || ciphertext->y.len > HPRE_SM2_KEY_BYTES ||
        ciphertext->c3.len != (size_t)EVP_MD_get_size(session->md) || ciphertext->c2.len > UINT_MAX ||
        ciphertext->c2.len > outsize || !hpre_sm2_load_private_key(session))
        return 0;

    c1.x = hpre_sm2_input(ciphertext->x);
    c1.y = hpre_sm2_input(ciphertext->y);
    c2 = hpre_sm2_input(ciphertext->c2);
    c3 = hpre_sm2_input(ciphertext->c3);
    request.out = wcrypto_new_sm2_dec_out(session->wd_ctx, c2.dsize);
    if (request.out == NULL)
        return 0;
    request.in = wcrypto_new_sm2_dec_in(session->wd_ctx, &c1, &c2, &c3);
    if (request.in == NULL || !hpre_sm2_run(session, &request))
        goto done;

    wcrypto_get_sm2_dec_out_params(request.out, &plaintext);
    if (plaintext != NULL && plaintext->dsize <= outsize) {
        memcpy(out, plaintext->data, plaintext->dsize);
        *outlen = plaintext->dsize;
        ok = 1;
    }
done:
    hpre_sm2_request_free(session, &request);
    return ok;
}

static int hpre_sm2_digest_valid(HPRE_SM2_BYTES digest)
{
    if (digest.len != HPRE_SM2_KEY_BYTES)
        return 0;
    for (size_t i = 0; i < digest.len; i++) {
        if (digest.data[i] != 0)
            return 1;
    }
    return 0;
}

static int hpre_sm2_read_scalar(unsigned char dst[HPRE_SM2_KEY_BYTES], const struct wd_dtb *src)
{
    if (src == NULL || src->dsize == 0 || src->dsize > HPRE_SM2_KEY_BYTES)
        return 0;
    memset(dst, 0, HPRE_SM2_KEY_BYTES - src->dsize);
    memcpy(dst + HPRE_SM2_KEY_BYTES - src->dsize, src->data, src->dsize);
    return 1;
}

int hpre_sm2_sign(HPRE_SM2_SESSION *session, HPRE_SM2_BYTES digest, HPRE_SM2_SIGNATURE *signature)
{
    struct wcrypto_ecc_op_data request = {.op_type = WCRYPTO_SM2_SIGN};
    struct wd_dtb input, *r = NULL, *s = NULL;
    int ok = 0;

    if (!hpre_sm2_digest_valid(digest) || !hpre_sm2_load_private_key(session))
        return 0;
    input = hpre_sm2_input(digest);
    request.out = wcrypto_new_sm2_sign_out(session->wd_ctx);
    if (request.out == NULL)
        return 0;
    request.in = wcrypto_new_sm2_sign_in(session->wd_ctx, &input, NULL, NULL, 1);
    if (request.in == NULL || !hpre_sm2_run(session, &request))
        goto done;

    wcrypto_get_sm2_sign_out_params(request.out, &r, &s);
    ok = hpre_sm2_read_scalar(signature->r, r) && hpre_sm2_read_scalar(signature->s, s);
done:
    hpre_sm2_request_free(session, &request);
    return ok;
}

int hpre_sm2_verify(HPRE_SM2_SESSION *session, HPRE_SM2_BYTES digest, const HPRE_SM2_SIGNATURE *signature)
{
    struct wcrypto_ecc_op_data request = {.op_type = WCRYPTO_SM2_VERIFY};
    struct wd_dtb input, r, s;
    int ok;

    if (!hpre_sm2_digest_valid(digest) || !hpre_sm2_load_public_key(session))
        return 0;
    input = hpre_sm2_input(digest);
    r = hpre_sm2_input((HPRE_SM2_BYTES){signature->r, sizeof(signature->r)});
    s = hpre_sm2_input((HPRE_SM2_BYTES){signature->s, sizeof(signature->s)});
    request.in = wcrypto_new_sm2_verf_in(session->wd_ctx, &input, &r, &s, NULL, 1);
    if (request.in == NULL)
        return 0;
    ok = hpre_sm2_run(session, &request);
    hpre_sm2_request_free(session, &request);
    return ok;
}

KAE_QUEUE_POOL_HEAD_S *wd_hpre_sm2_get_qnode_pool(void)
{
    return g_hpre_sm2_qnode_pool;
}

void wd_sm2_uninit_qnode_pool(void)
{
    (void)kae_queue_pool_destroy(&g_hpre_sm2_qnode_pool, NULL);
}

int hpre_module_sm2_init(void)
{
    if (kae_queue_pool_destroy(&g_hpre_sm2_qnode_pool, NULL) != 0)
        return 0;

    g_hpre_sm2_qnode_pool = kae_init_queue_pool(WCRYPTO_SM2);
    if (g_hpre_sm2_qnode_pool == NULL) {
        US_ERR("hpre sm2 queue pool init failed.");
        return 0;
    }

    async_register_poll_fn_v1(ASYNC_TASK_WD_ECC, hpre_sm2_poll);
    return 1;
}
