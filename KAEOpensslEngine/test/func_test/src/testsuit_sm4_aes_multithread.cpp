#include "testsuit_common.h"

using Sm4AesCipherMultiThreadTestGroup = CipherTest;

TEST_F(Sm4AesCipherMultiThreadTestGroup, test_sm4_aes_multi_thread)
{
    // Pair the padded and aligned inputs for each mode.
    struct Sample {
        const EVP_CIPHER *cipher;
        int length;
        int aligned_length;
        int padding;
    };
    const Sample samples[] = {
        {EVP_sm4_cbc(), SM4_NOINTEGER_SMALL_PACKAGE_SIZE, SM4_INTEGER_SMALL_PACKAGE_SIZE, 1},
        {EVP_aes_128_cbc(), AES_NOINTEGER_PACKAGE_SIZE, AES_INTEGER_PACKAGE_SIZE, 1},
        {EVP_aes_256_cbc(), AES_NOINTEGER_PACKAGE_SIZE, AES_INTEGER_PACKAGE_SIZE, 1},
#ifdef KAE_920LITE
        {EVP_aes_192_cbc(), AES_NOINTEGER_PACKAGE_SIZE, AES_INTEGER_PACKAGE_SIZE, 1},
        {EVP_sm4_ofb(), SM4_NOINTEGER_SMALL_PACKAGE_SIZE, SM4_INTEGER_SMALL_PACKAGE_SIZE, 0},
#else
        {EVP_sm4_ctr(), SM4_NOINTEGER_SMALL_PACKAGE_SIZE, SM4_INTEGER_SMALL_PACKAGE_SIZE, 0},
        {EVP_aes_128_ctr(), AES_NOINTEGER_PACKAGE_SIZE, AES_INTEGER_PACKAGE_SIZE, 0},
        {EVP_aes_256_ctr(), AES_NOINTEGER_PACKAGE_SIZE, AES_INTEGER_PACKAGE_SIZE, 0},
        {EVP_aes_128_ecb(), AES_NOINTEGER_PACKAGE_SIZE, AES_INTEGER_PACKAGE_SIZE, 1},
        {EVP_aes_256_ecb(), AES_NOINTEGER_PACKAGE_SIZE, AES_INTEGER_PACKAGE_SIZE, 1},
        {EVP_aes_128_xts(), AES_NOINTEGER_PACKAGE_SIZE, AES_INTEGER_PACKAGE_SIZE, 1},
        {EVP_aes_256_xts(), AES_NOINTEGER_PACKAGE_SIZE, AES_INTEGER_PACKAGE_SIZE, 1},
#endif
    };
    constexpr int cases = 2 * sizeof(samples) / sizeof(samples[0]);
    auto worker = [&](int i) {
        const auto &sample = samples[i / 2];
        int length = i % 2 ? sample.aligned_length : sample.length;
        EXPECT_EQ(sec_loop_cipher(engine, sample.cipher, length, 1 + i % 2,
                                  i % 2 ? 0 : sample.padding), 0) << "sample " << i;
    };
#ifdef KAE_920LITE
    // Cover both lengths of every cipher even with a single worker.
    static_assert(cases >= worker_count, "Each worker must have at least one sample");
    run_parallel([&](int id) {
        for (int i = id; i < cases; i += lite::sec_threads)
            worker(i);
    });
#else
    run_in_threads(cases, worker);
#endif
}
