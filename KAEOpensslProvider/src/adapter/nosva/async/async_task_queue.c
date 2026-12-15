/*
 * Copyright (C) 2019. Huawei Technologies Co.,Ltd.All rights reserved.
 *
 * Description: This file provides the implementation for the KAE engine async task queue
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

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#ifndef __USE_GNU
#define __USE_GNU
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <signal.h>
#include <errno.h>
#include <openssl/err.h>

#include "async_task_queue.h"
#include "../../common/kae_log.h"
#include "../../common/kae_utils.h"

#define ASYNC_POLL_TASK_NUM 4096

async_poll_queue_t g_async_poll_queue = {
    .init_mark = 0,
};

async_recv_t g_async_recv_func[ASYNC_TASK_WD_MAX];

int async_register_poll_fn_v1(int type, async_recv_t func)
{
    if (type < 0 || type >= ASYNC_TASK_WD_MAX) {
        US_ERR("alg register async func fail! alg type=%d", type);
        return -1;
    }

    g_async_recv_func[type] = func;
    return 0;
}

int async_poll_task_init_v1(void)
{
    int ret;

    kae_memset(&g_async_poll_queue, 0, sizeof(g_async_poll_queue));
    KAE_SPIN_INIT(g_async_poll_queue.task_lock);

    g_async_poll_queue.async_poll_task_queue_head =
        (async_poll_task *)malloc(sizeof(async_poll_task) * ASYNC_POLL_TASK_NUM);
    if (g_async_poll_queue.async_poll_task_queue_head == NULL) {
        US_ERR("no enough memory for task queue, errno=%d", errno);  // lint !e666
        return 0;
    }
    kae_memset(g_async_poll_queue.async_poll_task_queue_head, 0, sizeof(async_poll_task) * ASYNC_POLL_TASK_NUM);
    g_async_poll_queue.left_task = ASYNC_POLL_TASK_NUM;

    ret = sem_init(&g_async_poll_queue.empty_sem, 0, (unsigned int)g_async_poll_queue.left_task);
    if (ret != 0) {
        US_ERR("fail to init empty semaphore, errno=%d", errno);  // lint !e666
        goto _err;
    }

    if (sem_init(&g_async_poll_queue.full_sem, 0, 0) != 0) {
        US_ERR("fail to init full semaphore, errno=%d", errno);  // lint !e666
        sem_destroy(&g_async_poll_queue.empty_sem);
        goto _err;
    }

    US_DEBUG("async poll task init done.");
    return 1;
_err:
    OPENSSL_free(g_async_poll_queue.async_poll_task_queue_head);
    g_async_poll_queue.async_poll_task_queue_head = NULL;
    return 0;
}

int async_get_queue_task_v1(async_poll_task *task)
{
    int tail_pos;

    KAE_SPIN_LOCK(g_async_poll_queue.task_lock);

    tail_pos = g_async_poll_queue.tail_pos;
    *task = g_async_poll_queue.async_poll_task_queue_head[tail_pos];

    g_async_poll_queue.tail_pos = (tail_pos + 1) % ASYNC_POLL_TASK_NUM;
    g_async_poll_queue.cur_task--;
    g_async_poll_queue.left_task++;

    KAE_SPIN_UNLOCK(g_async_poll_queue.task_lock);

    if (sem_post(&g_async_poll_queue.empty_sem) != 0)
        US_ERR("post empty sem failed, errno:%d", errno);  // lint !e666

    US_DEBUG("get task end");
    return 1;
}

int async_submit_poll_task_v1(void *eng_ctx, op_done_t *op_done, enum task_type_wd type, int (*submit)(void *ctx))
{
    async_poll_task *task_queue;
    async_poll_task *task;
    int head_pos;

    if (sem_wait(&g_async_poll_queue.empty_sem) != 0) {
        US_ERR("wait empty sem failed, errno:%d", errno);  // lint !e666
        return -WD_EINVAL;
    }

    /* Reserve capacity first. Independent engines can submit in parallel. */
    if (submit != NULL) {
        int ret = submit(eng_ctx);
        if (ret != 0) {
            sem_post(&g_async_poll_queue.empty_sem);
            return ret;
        }
    }

    KAE_SPIN_LOCK(g_async_poll_queue.task_lock);
    head_pos = g_async_poll_queue.head_pos;
    task_queue = g_async_poll_queue.async_poll_task_queue_head;
    task = &task_queue[head_pos];
    task->eng_ctx = eng_ctx;
    task->op_done = op_done;
    task->type = type;

    head_pos = (head_pos + 1) % ASYNC_POLL_TASK_NUM;
    g_async_poll_queue.head_pos = head_pos;
    g_async_poll_queue.cur_task++;
    g_async_poll_queue.left_task--;

    KAE_SPIN_UNLOCK(g_async_poll_queue.task_lock);

    if (sem_post(&g_async_poll_queue.full_sem) != 0)
        US_ERR("post full sem failed, errno:%d", errno);  // lint !e666

    US_DEBUG("add task success");
    return 0;
}

int async_add_poll_task_v1(void *eng_ctx, op_done_t *op_done, enum task_type_wd type)
{
    US_DEBUG("start to add task to poll queue");
    return async_submit_poll_task_v1(eng_ctx, op_done, type, NULL) == 0;
}

void async_poll_task_free_v1(void)
{
    async_poll_task *tasks;

    KAE_SPIN_LOCK(g_async_poll_queue.task_lock);
    tasks = g_async_poll_queue.async_poll_task_queue_head;
    g_async_poll_queue.async_poll_task_queue_head = NULL;
    KAE_SPIN_UNLOCK(g_async_poll_queue.task_lock);
    if (tasks == NULL)
        return;
    OPENSSL_free(tasks);

    sem_destroy(&g_async_poll_queue.empty_sem);
    sem_destroy(&g_async_poll_queue.full_sem);

    US_DEBUG("async task free succ");
}
/*lint -e(10)*/
