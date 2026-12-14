#include "testsuit_common.h"

#ifdef KAE_920LITE
using Sm3MultithreadQueueTestGroup = QueueTest;

TEST_F(Sm3MultithreadQueueTestGroup, sm3_multithread_queuedigest_multiplexing)
{
    check_sec_queues(Algorithm::Digest, Scenario::Reuse, worker_count);
}

TEST_F(Sm3MultithreadQueueTestGroup, sm3_multithread_queuedigest_unmultiplexing)
{
    check_sec_queues(Algorithm::Digest, Scenario::Release, worker_count);
}
#else
static void check_sm3_queue(unsigned int delay)
{
    ENGINE *engine = ENGINE_by_id("kae");
    ASSERT_NE(engine, nullptr);
    auto check = [=](int) {
        EXPECT_EQ(sec2_loop_digest(engine, EVP_sm3(), SM3_ENGINE_PACKAGE_SIZE, 1), 0);
    };
    run_in_threads(10, check);
    sleep(delay);
    run_in_threads(10, check);
    ENGINE_free(engine);
}

TEST(Sm3MultithreadQueueTestGroup, sm3_multithread_queuedigest_multiplexing)
{
    check_sm3_queue(3);
}

TEST(Sm3MultithreadQueueTestGroup, sm3_multithread_queuedigest_unmultiplexing)
{
    check_sm3_queue(8);
}
#endif
