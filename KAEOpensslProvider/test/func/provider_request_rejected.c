/*
 * Copyright 2026 Huawei Technologies Co., Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */
#include <errno.h>
#include <stdatomic.h>
#include <uadk/v1/wd_aead.h>
#include <uadk/v1/wd_cipher.h>
#include <uadk/v1/wd_dh.h>
#include <uadk/v1/wd_digest.h>
#include <uadk/v1/wd_ecc.h>
#include <uadk/v1/wd_rsa.h>

static atomic_uint rejected_requests;

unsigned int kae_test_rejected_requests(void)
{
    return atomic_load_explicit(&rejected_requests, memory_order_relaxed);
}

/* Reject before submitting a request. The test leaves no operation in flight. */
#define REJECT(name, type) \
    int name(void *ctx, struct type *op, void *tag) \
    { \
        (void)ctx; \
        (void)op; \
        (void)tag; \
        atomic_fetch_add_explicit(&rejected_requests, 1, memory_order_relaxed); \
        return -EIO; \
    }

REJECT(wcrypto_do_cipher, wcrypto_cipher_op_data)
REJECT(wcrypto_do_aead, wcrypto_aead_op_data)
REJECT(wcrypto_do_digest, wcrypto_digest_op_data)
REJECT(wcrypto_do_rsa, wcrypto_rsa_op_data)
REJECT(wcrypto_do_dh, wcrypto_dh_op_data)
REJECT(wcrypto_do_sm2, wcrypto_ecc_op_data)
