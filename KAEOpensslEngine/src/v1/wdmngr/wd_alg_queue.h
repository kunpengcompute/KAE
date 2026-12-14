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

#ifndef __WD_ALG_QUEUE_H
#define __WD_ALG_QUEUE_H

#include <uadk/v1/wd.h>
#include "../../utils/engine_utils.h"

/* Only HPRE requests use the 920Lite BD. SEC uses the libwd default. */
#ifdef KAE_920LITE
#define KAE_SET_HPRE_BD(op) ((op)->bd_type = WCRYPTO_BD_HISI)
#else
#define KAE_SET_HPRE_BD(op) ((void)0)
#endif

struct wd_queue *wd_new_queue(int algtype);

void wd_free_queue(struct wd_queue *queue);

int wd_get_nosva_dev_num(const char *algorithm);
#endif
