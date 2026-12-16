/*
 * Copyright 2026 Huawei Technologies Co., Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */
#include <stddef.h>
#include <uadk/v1/wd_aead.h>
#include <uadk/v1/wd_cipher.h>
#include <uadk/v1/wd_dh.h>
#include <uadk/v1/wd_rsa.h>

#define REJECT(name, type) \
    void *name(struct wd_queue *q, struct type *setup) \
    { \
        (void)q; \
        (void)setup; \
        return NULL; \
    }

REJECT(wcrypto_create_aead_ctx, wcrypto_aead_ctx_setup)
REJECT(wcrypto_create_cipher_ctx, wcrypto_cipher_ctx_setup)
REJECT(wcrypto_create_dh_ctx, wcrypto_dh_ctx_setup)
REJECT(wcrypto_create_rsa_ctx, wcrypto_rsa_ctx_setup)
