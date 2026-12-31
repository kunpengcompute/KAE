/* SPDX-License-Identifier: Apache-2.0 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>
#include <wd_aead.h>
#include <wd_ecc.h>
#include <wd_rsa.h>
#include "perf.h"

/*
 * The engine may return success after falling back to OpenSSL. Unlike the
 * single-operation async test probe, track synchronous completions in the
 * calling worker only. Resolve each libwd function once during warm-up.
 */
_Thread_local enum family completed;

#define OBSERVE(kind, type, family, final_request)                                                                     \
    int wcrypto_do_##kind(void *ctx, struct wcrypto_##type##_op_data *op, void *tag)                                   \
    {                                                                                                                  \
        static _Thread_local __typeof__(&wcrypto_do_##kind) submit;                                                    \
        if (!submit) {                                                                                                 \
            submit = dlsym(RTLD_NEXT, __func__);                                                                       \
            if (!submit) {                                                                                             \
                fprintf(stderr, "%s: %s\n", __func__, dlerror());                                                      \
                return -WD_EINVAL;                                                                                     \
            }                                                                                                          \
        }                                                                                                              \
        int ret = submit(ctx, op, tag);                                                                                \
        if (!ret && !tag && op->status == WD_SUCCESS && (final_request))                                               \
            completed = family;                                                                                        \
        return ret;                                                                                                    \
    }

OBSERVE(rsa, rsa, RSA_OP, op->bd_type == WCRYPTO_BD_HISI)
OBSERVE(sm2, ecc, SM2_OP, op->bd_type == WCRYPTO_BD_HISI)
OBSERVE(ecdsa, ecc, ECDSA_OP, op->bd_type == WCRYPTO_BD_HISI)
OBSERVE(cipher, cipher, CIPHER, 1)
OBSERVE(aead, aead, AEAD, op->state == WCRYPTO_AEAD_MSG_END)
OBSERVE(digest, digest, DIGEST, op->has_next == WCRYPTO_DIGEST_END)
