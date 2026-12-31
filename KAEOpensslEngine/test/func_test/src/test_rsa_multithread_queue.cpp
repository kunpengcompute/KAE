#include "testsuit_common.h"

static void check_rsa_worker(int)
{
    const Bytes input(9, 0x31);
    for (int i = 0; i < 100; ++i)
        ASSERT_EQ(rsa_various_padding_mode(2048, input, RSA_PKCS1_PADDING), 1);
}

#ifdef KAE_920LITE
using RsaMultithreadQueueTestGroup = QueueTest;
#else
using RsaMultithreadQueueTestGroup = ::testing::Test;

static void check_rsa_queue_threads(unsigned int delay)
{
    run_in_threads(10, check_rsa_worker);
    sleep(delay);
    run_in_threads(10, check_rsa_worker);
}
#endif

TEST_F(RsaMultithreadQueueTestGroup, RsaMultiTaskQueueMultiplexing)
{
#ifdef KAE_920LITE
    check_queues(Algorithm::Rsa, Scenario::Reuse, check_rsa_worker);
#else
    check_rsa_queue_threads(3);
#endif
}

TEST_F(RsaMultithreadQueueTestGroup, RsaMultiTaskQueueRelease)
{
#ifdef KAE_920LITE
    check_queues(Algorithm::Rsa, Scenario::Release, check_rsa_worker);
#else
    check_rsa_queue_threads(8);
#endif
}
