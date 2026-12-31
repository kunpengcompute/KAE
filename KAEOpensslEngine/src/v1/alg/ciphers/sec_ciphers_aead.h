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

#ifndef SEC_CIPHERS_AEAD_H
#define SEC_CIPHERS_AEAD_H
#include <openssl/engine.h>
#include <uadk/v1/wd_aead.h>
#include "../../wdmngr/wd_queue_memory.h"

#define SEC_CIPHER_INPUT_SIZE (256 * 1024)

extern KAE_QUEUE_POOL_HEAD_S *g_sec_aeads_qnode_pool;

EVP_CIPHER *sec_ciphers_set_gcm_method(int nid, int keylen);
void sec_sm4_gcm_set_enabled(int enabled);
int wd_aead_init_qnode_pool(void);
void wd_aead_uninit_qnode_pool(void);
int sec_aead_engine_ctx_poll(void *engnine_ctx);
KAE_QUEUE_POOL_HEAD_S *wd_aead_get_qnode_pool(void);
void wd_aead_free_engine_ctx(void *engine_ctx);

#endif
