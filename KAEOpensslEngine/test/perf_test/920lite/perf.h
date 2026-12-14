/* SPDX-License-Identifier: Apache-2.0 */
#ifndef KAE_920LITE_PERF_H
#define KAE_920LITE_PERF_H

#include <openssl/engine.h>

#if OPENSSL_VERSION_NUMBER < 0x10101000L || OPENSSL_VERSION_NUMBER >= 0x30000000L
#error "The 920Lite engine requires OpenSSL 1.1.1"
#endif

enum family {
    NONE,
    RSA_OP,
    SM2_OP,
    ECDSA_OP,
    CIPHER,
    AEAD,
    DIGEST
};
enum operation {
    KEYGEN,
    ENCRYPT,
    DECRYPT,
    SIGN,
    VERIFY,
    HASH,
    MAC,
    OP_COUNT
};

struct worker;
typedef int (*operation_fn)(void *ctx, enum operation op);

extern _Thread_local enum family completed;
int measure(struct worker *worker, enum family family, enum operation op, int bytes, operation_fn run, void *ctx);
int benchmark(struct worker *worker, ENGINE *engine, const char *name, int bytes);

#endif
