// SPDX-License-Identifier: Apache-2.0
#pragma once

// queue_test.cpp uses only engine pool metadata. The UADK handle stays opaque
// so the regular kaetest build does not require the board SDK.
struct wd_queue;
