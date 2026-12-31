#include "testsuit_common.h"

#ifdef KAE_920LITE
using Sm4MultithreadQueueTestGroup = QueueTest;

TEST_F(Sm4MultithreadQueueTestGroup, sm4_cbc_cipher_multithread_queue_multiplexing)
{
    check_sec_queues(Algorithm::Cipher, Scenario::Reuse, worker_count);
}

TEST_F(Sm4MultithreadQueueTestGroup, sm4_cbc_cipher_multithread_queue_unmultiplexing)
{
    check_sec_queues(Algorithm::Cipher, Scenario::Release, worker_count);
}
#else
static void check_sm4_queue(const EVP_CIPHER *cipher, unsigned int delay)
{
    ENGINE *engine = ENGINE_by_id("kae");
    ASSERT_NE(engine, nullptr);
    auto check = [=](int) {
        EXPECT_EQ(sec_loop_cipher(engine, cipher, SM4_INTEGER_SMALL_PACKAGE_SIZE, 1, 0), 0);
    };
    run_in_threads(10, check);
    sleep(delay);
    run_in_threads(10, check);
    ENGINE_free(engine);
}

TEST(Sm4MultithreadQueueTestGroup, sm4_ctr_cipher_multithread_queue_multiplexing)
{
    check_sm4_queue(EVP_sm4_ctr(), 3);
}

TEST(Sm4MultithreadQueueTestGroup, sm4_ctr_cipher_multithread_queue_unmultiplexing)
{
    check_sm4_queue(EVP_sm4_ctr(), 8);
}

TEST(Sm4MultithreadQueueTestGroup, sm4_cbc_cipher_multithread_queue_multiplexing)
{
    check_sm4_queue(EVP_sm4_cbc(), 3);
}

TEST(Sm4MultithreadQueueTestGroup, sm4_cbc_cipher_multithread_queue_unmultiplexing)
{
    check_sm4_queue(EVP_sm4_cbc(), 8);
}
#endif
