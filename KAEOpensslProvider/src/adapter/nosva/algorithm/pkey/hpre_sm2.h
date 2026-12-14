/*
 * Copyright (C) 2019. Huawei Technologies Co.,Ltd.All rights reserved.
 *
 * Description:  HPRE sessions and request data for SM2 operations.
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

#ifndef HPRE_SM2_H
#define HPRE_SM2_H

#include <stddef.h>
#include <openssl/types.h>

#define HPRE_SM2_KEY_BYTES 32

typedef struct hpre_sm2_session HPRE_SM2_SESSION;

typedef struct {
    const unsigned char *data;
    size_t len;
} HPRE_SM2_BYTES;

typedef struct {
    HPRE_SM2_BYTES x;
    HPRE_SM2_BYTES y;
    HPRE_SM2_BYTES c2;
    HPRE_SM2_BYTES c3;
} HPRE_SM2_CIPHERTEXT;

typedef struct {
    unsigned char r[HPRE_SM2_KEY_BYTES];
    unsigned char s[HPRE_SM2_KEY_BYTES];
} HPRE_SM2_SIGNATURE;

/* Encryption output is borrowed for the duration of this callback. */
typedef int hpre_sm2_ciphertext_cb(const HPRE_SM2_CIPHERTEXT *ciphertext, void *arg);

struct KAE_QUEUE_POOL_HEAD;
extern struct KAE_QUEUE_POOL_HEAD *g_hpre_sm2_qnode_pool;

int hpre_module_sm2_init(void);
void wd_sm2_uninit_qnode_pool(void);
struct KAE_QUEUE_POOL_HEAD *wd_hpre_sm2_get_qnode_pool(void);

/* The caller keeps libctx alive. Each session retains its digest, key and queue. */
HPRE_SM2_SESSION *hpre_sm2_session_new(OSSL_LIB_CTX *libctx, EVP_MD *md, EC_KEY *key);
void hpre_sm2_session_free(HPRE_SM2_SESSION *session);
int hpre_sm2_encrypt(HPRE_SM2_SESSION *session, HPRE_SM2_BYTES plaintext,
    hpre_sm2_ciphertext_cb *consume, void *arg);
int hpre_sm2_decrypt(HPRE_SM2_SESSION *session, const HPRE_SM2_CIPHERTEXT *ciphertext,
    unsigned char *out, size_t outsize, size_t *outlen);
int hpre_sm2_sign(HPRE_SM2_SESSION *session, HPRE_SM2_BYTES digest, HPRE_SM2_SIGNATURE *signature);
int hpre_sm2_verify(HPRE_SM2_SESSION *session, HPRE_SM2_BYTES digest, const HPRE_SM2_SIGNATURE *signature);

#endif
