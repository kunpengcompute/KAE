#include "testsuit_common.h"

static void check_rsa_queue(unsigned int delay)
{
    const Bytes input(9, 0x31);
    for (int i = 0; i < 5; ++i) {
        ASSERT_EQ(rsa_various_padding_mode(2048, input, RSA_PKCS1_PADDING), 1);
        sleep(delay);
    }
}

TEST(RsaQueueFooCalcTest, case1_sleep_8s_queue_release)
{
    check_rsa_queue(8);
}

TEST(RsaQueueFooCalcTest, case2_sleep_3s_multiplexing)
{
    check_rsa_queue(3);
}
