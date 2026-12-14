// SPDX-License-Identifier: Apache-2.0
// These checks run with OpenSSL alone. They are not linked into kaetest.
#include "testsuit_common.h"
#include "gtest/gtest-spi.h"

TEST(TestHelpers, ReturnsJobResult)
{
    EXPECT_EQ(run_async_job([] { return 1; }), 1);
    EXPECT_EQ(run_async_job([] { return 0; }), 0);
    EXPECT_EQ(run_async_job([] { return ASYNC_pause_job() == 1 ? -1 : 0; }), -1);
}

TEST(TestHelpers, ResumesAfterNotification)
{
    int fds[2];
    ASSERT_EQ(pipe(fds), 0);
    int result = run_async_job([&] {
        auto *ctx = ASYNC_get_wait_ctx(ASYNC_get_current_job());
        if (!ASYNC_WAIT_CTX_set_wait_fd(ctx, fds, fds[0], nullptr, nullptr) ||
            write(fds[1], "x", 1) != 1 || !ASYNC_pause_job())
            return 0;
        char byte;
        return read(fds[0], &byte, 1) == 1 && byte == 'x' ? 1 : 0;
    });
    close(fds[0]);
    close(fds[1]);
    EXPECT_EQ(result, 1);
}

TEST(TestHelpers, RejectsMissingAlgorithms)
{
    Bytes input(16), output;
    CipherData data(EVP_get_cipherbyname("aes-192-xts"));
    EXPECT_EQ(data.transform(nullptr, true, input, output, 16, true), 0);
    EXPECT_EQ(digest_message(nullptr, EVP_get_digestbyname("invalid-digest"), input, 16, output), 0);
}

TEST(TestHelpers, ChecksActualOutputLengths)
{
    Bytes input(191), encrypted, output, reference;
    CipherData data(EVP_sm4_cbc());
    ASSERT_TRUE(data.randomize(input));
    EXPECT_EQ(data.transform(nullptr, true, input, encrypted, 17, false), 0);
    ASSERT_EQ(data.transform(nullptr, true, input, encrypted, 17, true), 1);
    ASSERT_EQ(encrypted.size(), 192u);
    ASSERT_EQ(data.transform(nullptr, false, encrypted, output, 19, true), 1);
    EXPECT_EQ(output, input);
    ASSERT_EQ(digest_message(nullptr, EVP_sm3(), input, 17, output), 1);
    ASSERT_EQ(digest_message(nullptr, EVP_sm3(), input, input.size(), reference), 1);
    EXPECT_EQ(output.size(), 32u);
    EXPECT_EQ(output, reference);
}

TEST(TestHelpers, ReportsChildFailure)
{
    static const pid_t parent = getpid();
    EXPECT_NONFATAL_FAILURE(run_fork_test([] {
        if (getpid() != parent)
            _exit(EXIT_FAILURE);
    }), "Child check failed");
}

TEST(TestHelpers, ReportsWorkerFailure)
{
    EXPECT_NONFATAL_FAILURE_ON_ALL_THREADS(
        run_in_threads(2, [](int i) { EXPECT_NE(i, 1) << "worker failed"; }), "worker failed");
}

#ifdef KAE_920LITE
TEST(TestHelpers, SecReservesAllTenQueuesBeforeReturningAny)
{
    int slots[10], held = 0, peak = 0;
    auto get = [&] {
        ++held;
        if (peak < held)
            peak = held;
        return &slots[held - 1];
    };
    auto put = [&](int *) { --held; return 1; };
    ASSERT_TRUE(lite::reserve_queues(10, get, put));
    EXPECT_EQ(peak, 10);
    EXPECT_EQ(held, 0);
    auto unexpected = []() -> int * {
        ADD_FAILURE() << "Invalid batch must not acquire queues";
        return nullptr;
    };
    EXPECT_FALSE(lite::reserve_queues(11, unexpected, put));
    EXPECT_FALSE(lite::reserve_queues(0, unexpected, put));
}

TEST(TestHelpers, SecRejectsShortageAndReturnsPartialBatch)
{
    int slots[9], held = 0;
    auto get = [&]() -> int * { return held < 9 ? &slots[held++] : nullptr; };
    auto put = [&](int *) { --held; return 1; };
    auto result = lite::reserve_queues(10, get, put);
    ASSERT_FALSE(result);
    EXPECT_NE(strstr(result.message(), "9/10"), nullptr);
    EXPECT_EQ(held, 0);
    EXPECT_TRUE(lite::reserve_queues(1, get, put));
}

TEST(TestHelpers, SecContinuesCleanupAfterFailedReturn)
{
    int slots[10], acquired = 0, attempts = 0;
    auto get = [&] { return &slots[acquired++]; };
    auto put = [&](int *) { return ++attempts == 2 ? 0 : 1; };
    EXPECT_FALSE(lite::reserve_queues(10, get, put));
    EXPECT_EQ(attempts, 10);
}
#endif
