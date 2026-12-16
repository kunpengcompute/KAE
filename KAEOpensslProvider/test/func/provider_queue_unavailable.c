/*
 * Copyright 2026 Huawei Technologies Co., Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */
#include <errno.h>
#include <uadk/v1/wd.h>

/* Simulate a queue that cannot be opened after device discovery succeeds. */
int wd_request_queue(struct wd_queue *queue)
{
    (void)queue;
    return -ENODEV;
}
