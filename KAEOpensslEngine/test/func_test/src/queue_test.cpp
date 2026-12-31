// SPDX-License-Identifier: Apache-2.0
#include "testsuit_common.h"

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <dlfcn.h>
#include <mutex>
#include <map>
#include <thread>
#include "../../../src/v1/wdmngr/wd_queue_memory.h"

namespace {
using Algorithm = QueueTest::Algorithm;
using Pool = KAE_QUEUE_POOL_HEAD_S;

struct SecPool {
    Algorithm algorithm;
    const char *reset;
    const char *address;
    const char *free_context;
};

constexpr SecPool sec_pools[] = {
    {Algorithm::Cipher, "wd_ciphers_init_qnode_pool", "g_sec_ciphers_qnode_pool", "wd_ciphers_free_engine_ctx"},
    {Algorithm::Digest, "wd_digests_init_qnode_pool", "g_sec_digests_qnode_pool", "wd_digests_free_engine_ctx"},
    {Algorithm::Gcm, "wd_aead_init_qnode_pool", "g_sec_aeads_qnode_pool", "wd_aead_free_engine_ctx"},
};

const SecPool *sec_pool(Algorithm algorithm)
{
    for (const auto &entry : sec_pools)
        if (entry.algorithm == algorithm)
            return &entry;
    return nullptr;
}

testing::AssertionResult reserve_pool(void *module, const SecPool &entry, int count)
{
    auto address = static_cast<Pool **>(dlsym(module, entry.address));
    auto get = reinterpret_cast<decltype(&kae_get_node_from_pool)>(dlsym(module, "kae_get_node_from_pool"));
    auto put = reinterpret_cast<decltype(&kae_put_node_to_pool)>(dlsym(module, "kae_put_node_to_pool"));
    if (!address || !*address || !get || !put)
        return testing::AssertionFailure() << "Unavailable SEC queue pool or accessors for " << entry.address;
    Pool *pool = *address;
    return lite::reserve_queues(count, [=] { return get(pool); },
                               [=](KAE_QUEUE_DATA_NODE_S *node) { return put(pool, node); });
}

void run_batch(int worker_count, const std::function<void(int)> &worker)
{
    if (worker_count == 1) {
        worker(0);
        return;
    }
    std::mutex mutex;
    std::condition_variable ready;
    int arrived = 0;
    run_in_threads(worker_count, [&](int id) {
        // Start the batch together, even when the operations are short.
        std::unique_lock<std::mutex> lock(mutex);
        if (++arrived == worker_count) {
            ready.notify_all();
        } else {
            ASSERT_TRUE(ready.wait_for(lock, std::chrono::seconds(30),
                                       [&] { return arrived == worker_count; }));
        }
        lock.unlock();
        SCOPED_TRACE(id);
        worker(id);
    });
}

// Only inspect idle slots after run_in_threads has joined all workers.
// pool_use_num is a high-water mark and can stay nonzero after a release.
std::map<const wd_queue *, time_t> cached_queues(const KAE_QUEUE_POOL_HEAD_S *pool)
{
    std::map<const wd_queue *, time_t> queues;
    for (; pool; pool = pool->next) {
        for (int i = 0; i < pool->pool_use_num; ++i) {
            auto *node = pool->kae_queue_pool[i].node_data;
            if (node && node->kae_wd_queue)
                queues.emplace(node->kae_wd_queue, pool->kae_queue_pool[i].add_time);
        }
    }
    return queues;
}

// A reserved queue alone is not evidence that an EVP worker used it.
bool has_sec_context(const Pool *pool)
{
    for (; pool; pool = pool->next)
        for (int i = 0; i < pool->pool_use_num; ++i) {
            auto *node = pool->kae_queue_pool[i].node_data;
            if (node && node->engine_ctx)
                return true;
        }
    return false;
}
} // namespace

constexpr int QueueTest::worker_count;

void QueueTest::SetUp()
{
    ASSERT_NO_FATAL_FAILURE(LiteTest::SetUp());
    Dl_info info = {};
    auto init = ENGINE_get_init_function(engine);
    ASSERT_NE(init, nullptr);
    ASSERT_NE(dladdr(reinterpret_cast<void *>(init), &info), 0);
    module = dlopen(info.dli_fname, RTLD_NOW | RTLD_NOLOAD);
    ASSERT_NE(module, nullptr) << dlerror();
}

void QueueTest::TearDown()
{
    if (using_sec)
        reset_sec();
    if (reset_pool)
        EXPECT_EQ(reset_pool(), reset_success);
    if (module)
        dlclose(module);
    LiteTest::TearDown();
}

// SEC pools are independent caches on the same device. Only reset them at
// test boundaries, with no live EVP context, worker or outstanding async job.
void QueueTest::reset_sec()
{
    for (const auto &entry : sec_pools) {
        auto reset = reinterpret_cast<decltype(reset_pool)>(dlsym(module, entry.reset));
        if (!reset) {
            ADD_FAILURE() << "Missing " << entry.reset;
            continue;
        }
        EXPECT_EQ(reset(), 0) << entry.reset;
    }
}

void QueueTest::prepare_sec(Algorithm algorithm, int count)
{
    const auto *entry = sec_pool(algorithm);
    ASSERT_NE(entry, nullptr);
    if (!using_sec) {
        using_sec = true;
        reset_sec();
        ASSERT_FALSE(HasFailure());
    }
    if (algorithm == Algorithm::Digest) {
        ASSERT_NE(ENGINE_get_digest(engine, NID_sm3), EVP_sm3()) << "Digest bound to software";
        ASSERT_NE(ENGINE_get_digest(engine, NID_sha256), EVP_sha256()) << "Digest bound to software";
    } else if (algorithm == Algorithm::Gcm) {
        ASSERT_EQ(count, 1);
        ASSERT_NE(ENGINE_get_cipher(engine, NID_aes_128_gcm), EVP_aes_128_gcm()) << "GCM bound to software";
        // A partial GCM block needs a cipher queue while AEAD is still active.
        ASSERT_TRUE(reserve_pool(module, *sec_pool(Algorithm::Cipher), 1)) << "GCM tail";
    }
    ASSERT_TRUE(reserve_pool(module, *entry, count)) << entry->address;
}

void QueueTest::fork_sec(Algorithm algorithm, void (*check)())
{
    // Do not inherit cached queues. The child exits via _exit without TearDown.
    reset_sec();
    ASSERT_FALSE(HasFailure());
    run_fork_test([=] {
        prepare_sec(algorithm);
        if (!HasFailure())
            check();
        reset_sec();
    });
}

void QueueTest::run_sec_workers(Algorithm algorithm, const std::function<void(int)> &worker)
{
    RecordProperty("sec_threads", lite::sec_threads);
    ASSERT_NO_FATAL_FAILURE(prepare_sec(algorithm, lite::sec_threads));
    run_batch(lite::sec_threads, worker);
}

void QueueTest::check_sec_queues(Algorithm algorithm, Scenario scenario, int max_threads)
{
    // Keep the stress workload per worker even when running it serially.
    const int iterations = max_threads == 1 ? 5 : 100;
    const int threads = std::min(max_threads, lite::sec_threads);
    RecordProperty("sec_threads", threads);
    check_queues(algorithm, scenario, [=](int) {
        for (int i = 0; i < iterations; ++i) {
            if (algorithm == Algorithm::Digest) {
                ASSERT_EQ(sec2_loop_digest(engine, EVP_sm3(), SM3_ENGINE_PACKAGE_SIZE, 1), 0);
            } else {
                ASSERT_EQ(sec_loop_cipher(engine, EVP_sm4_cbc(), SM4_INTEGER_SMALL_PACKAGE_SIZE, 1, 0), 0);
            }
        }
    }, threads);
}

void QueueTest::check_queues(Algorithm algorithm, Scenario scenario,
                             const std::function<void(int)> &worker, int threads)
{
    // The three HPRE algorithms share a device, each with its own cache.
    static const struct {
        Algorithm algorithm;
        const char *reset;
        int success;
        const char *pool;
    } pools[] = {
        {Algorithm::Rsa, "wd_hpre_init_qnode_pool", 0, "g_hpre_rsa_qnode_pool"},
        {Algorithm::Sm2, "wd_sm2_init_qnode_pool", 0, "g_hpre_sm2_qnode_pool"},
        {Algorithm::Ecdsa, "hpre_ecdsa_init_pool", 1, "g_ecdsa_pool"},
    };

    Pool *pool = nullptr;
    const auto *entry = sec_pool(algorithm);
    if (entry) {
        ASSERT_NO_FATAL_FAILURE(prepare_sec(algorithm, threads));
        auto address = static_cast<Pool **>(dlsym(module, entry->address));
        ASSERT_NE(address, nullptr) << entry->address;
        pool = *address;
    } else {
        for (const auto &hpre : pools) {
            auto reset = reinterpret_cast<decltype(reset_pool)>(dlsym(module, hpre.reset));
            ASSERT_NE(reset, nullptr) << dlerror();
            ASSERT_EQ(reset(), hpre.success) << hpre.reset;
            if (hpre.algorithm == algorithm) {
                reset_pool = reset;
                reset_success = hpre.success;
                auto address = static_cast<Pool **>(dlsym(module, hpre.pool));
                ASSERT_NE(address, nullptr) << dlerror();
                pool = *address;
            }
        }
        ASSERT_TRUE(cached_queues(pool).empty());
    }
    ASSERT_NE(pool, nullptr);
    run_batch(threads, worker);
    if (HasFailure())
        return;
    const auto first = cached_queues(pool);
    ASSERT_FALSE(first.empty()) << "No queue cached after the first batch";
    if (entry) {
        ASSERT_EQ(first.size(), static_cast<size_t>(threads));
        ASSERT_TRUE(has_sec_context(pool)) << "No SEC queue used";
    }

    if (scenario == Scenario::Release) {
        auto release = reinterpret_cast<decltype(&kae_queue_pool_check_and_release)>(
            dlsym(module, "kae_queue_pool_check_and_release"));
        ASSERT_NE(release, nullptr) << dlerror();
        std::this_thread::sleep_for(std::chrono::seconds(8));
        release_engine_ctx_cb cleanup = algorithm == Algorithm::Sm2 ? free : nullptr;
        if (entry) {
            cleanup = reinterpret_cast<release_engine_ctx_cb>(dlsym(module, entry->free_context));
            ASSERT_NE(cleanup, nullptr) << entry->free_context;
        }
        release(pool, cleanup);
        ASSERT_TRUE(cached_queues(pool).empty()) << "Idle queues were not released";
        if (entry)
            ASSERT_NO_FATAL_FAILURE(prepare_sec(algorithm, threads));
    } else {
        std::this_thread::sleep_for(std::chrono::seconds(3));
        ASSERT_EQ(cached_queues(pool), first);
    }

    run_batch(threads, worker);
    const auto second = cached_queues(pool);
    ASSERT_FALSE(second.empty()) << "No queue cached after the second batch";
    if (entry) {
        ASSERT_EQ(second.size(), static_cast<size_t>(threads));
        ASSERT_TRUE(has_sec_context(pool)) << "No SEC queue used";
    }
    if (scenario == Scenario::Reuse) {
        // The second batch may need fewer queues. At least one original queue
        // must have been checked out and returned with a new timestamp.
        bool reused = false;
        for (const auto &queue : first) {
            auto it = second.find(queue.first);
            ASSERT_NE(it, second.end());
            if (it->second != queue.second)
                reused = true;
        }
        EXPECT_TRUE(reused) << "No first-batch queue was reused";
    }
}
