#include "testsuit_common.h"

class CipherAsyncTest : public CipherTest, public testing::WithParamInterface<AlgorithmParam>
{
public:
    static std::vector<AlgorithmParam> GenerateData()
    {
        std::vector<AlgorithmParam> params;
#ifdef KAE_920LITE
        for (const char *name : lite::ciphers) {
#else
        for (const char *name : {"sm4-cbc", "sm4-ctr", "sm4-ecb", "sm4-ofb",
                                 "aes-128-cbc", "aes-192-cbc", "aes-256-cbc",
                                 "aes-128-ctr", "aes-192-ctr", "aes-256-ctr",
                                 "aes-128-ecb", "aes-192-ecb", "aes-256-ecb",
                                 "aes-128-xts", "aes-256-xts"}) {
#endif
            if (!strncmp(name, "sm4-", 4)) {
                for (int length : {191, 256, 512, 1024, 512 * 1024, 513 * 1024})
                    params.push_back({name, length});
            } else {
                params.push_back({name, 1024});
            }
        }
        return params;
    }

protected:
    enum Mode { EngineSync, EngineAsync, SoftwareAsync };
    const EVP_CIPHER *cipher = nullptr;

    void SetUp() override
    {
        ASSERT_NO_FATAL_FAILURE(CipherTest::SetUp());
        cipher = EVP_get_cipherbyname(GetParam().name);
        ASSERT_NE(cipher, nullptr) << "Unknown cipher " << GetParam().name;
    }

    void check_round_trip(Mode enc, Mode dec, int iterations = 1)
    {
        CipherData data(cipher);
        Bytes input(GetParam().length), reference, encrypted, decrypted;
        ASSERT_TRUE(data.randomize(input));
        ASSERT_EQ(data.transform(nullptr, true, input, reference, input.size(), true), 1);
        ASSERT_FALSE(reference.empty());

        auto encrypt = [&] {
            return data.transform(enc == SoftwareAsync ? nullptr : engine, true,
                                  input, encrypted, input.size(), true);
        };
        auto decrypt = [&] {
            return data.transform(dec == SoftwareAsync ? nullptr : engine, false,
                                  encrypted, decrypted, encrypted.size(), true);
        };
        for (int i = 0; i < iterations; ++i) {
            ASSERT_EQ(enc == EngineSync ? encrypt() : run_async_job(encrypt), 1);
            ASSERT_EQ(encrypted.size(), reference.size());
            ASSERT_EQ(encrypted, reference);
            ASSERT_EQ(dec == EngineSync ? decrypt() : run_async_job(decrypt), 1);
            ASSERT_EQ(decrypted.size(), input.size());
            ASSERT_EQ(decrypted, input);
        }
    }
};

INSTANTIATE_TEST_SUITE_P(InitCipherAsyncTestData, CipherAsyncTest,
                         ::testing::ValuesIn(CipherAsyncTest::GenerateData()), algorithm_case_name);

TEST_P(CipherAsyncTest, sync_cipher_test)
{
    check_round_trip(EngineSync, EngineSync, 500);
}

TEST_P(CipherAsyncTest, async_cipher_test1)
{
    check_round_trip(EngineSync, EngineAsync);
}

TEST_P(CipherAsyncTest, async_cipher_test2)
{
    check_round_trip(EngineAsync, EngineSync);
}

TEST_P(CipherAsyncTest, async_cipher_test3)
{
    check_round_trip(EngineAsync, EngineAsync);
}

TEST_P(CipherAsyncTest, async_cipher_test4)
{
    check_round_trip(SoftwareAsync, EngineAsync);
}

TEST_P(CipherAsyncTest, async_cipher_test5)
{
    check_round_trip(EngineAsync, SoftwareAsync);
}

TEST_P(CipherAsyncTest, sync_cipher_multi_thread_test)
{
    auto worker = [this](int) { check_round_trip(EngineSync, EngineSync, 1000); };
#ifdef KAE_920LITE
    run_parallel(worker);
#else
    run_in_threads(10, worker);
#endif
}

#ifdef KAE_920LITE
class CipherBoundary : public CipherTest, public testing::WithParamInterface<const char *> {};

INSTANTIATE_TEST_SUITE_P(KAE920Lite, CipherBoundary, testing::ValuesIn(lite::ciphers), lite::parameter_name);

TEST_P(CipherBoundary, ThresholdAndRepeatedUpdates)
{
    const EVP_CIPHER *cipher = EVP_get_cipherbyname(GetParam());
    ASSERT_NE(cipher, nullptr);
    const int step = EVP_CIPHER_mode(cipher) == EVP_CIPH_CBC_MODE ? 16 : 1;
    CipherData data(cipher);
    for (int chunk : {192 - step, 192, 192 + step}) {
        SCOPED_TRACE(chunk);
        for (int count : {1, 3}) {
            SCOPED_TRACE(count);
            Bytes input(chunk * count), reference, encrypted, plain;
            ASSERT_TRUE(data.randomize(input));
            ASSERT_EQ(data.transform(nullptr, true, input, reference, input.size(), false), 1);
            ASSERT_EQ(data.transform(engine, true, input, encrypted, chunk, false), 1);
            ASSERT_EQ(encrypted, reference);
            ASSERT_EQ(data.transform(engine, false, encrypted, plain, chunk, false), 1);
            ASSERT_EQ(plain, input);
        }
    }
}

TEST_P(CipherBoundary, UnalignedInput)
{
    const EVP_CIPHER *cipher = EVP_get_cipherbyname(GetParam());
    ASSERT_NE(cipher, nullptr);
    const bool cbc = EVP_CIPHER_mode(cipher) == EVP_CIPH_CBC_MODE;
    CipherData data(cipher);
    Bytes input(401), reference, encrypted, plain;
    ASSERT_TRUE(data.randomize(input));
    ASSERT_EQ(data.transform(nullptr, true, input, reference, input.size(), cbc), 1);
    ASSERT_EQ(data.transform(engine, true, input, encrypted, 193, cbc), 1);
    ASSERT_EQ(encrypted, reference);
    ASSERT_EQ(data.transform(engine, false, encrypted, plain, 191, cbc), 1);
    ASSERT_EQ(plain, input);
    if (cbc) {
        // Force the last plaintext byte to zero via the preceding CBC block.
        ASSERT_EQ(encrypted.size(), 416u);
        encrypted[encrypted.size() - 17] ^= 15;
        EXPECT_EQ(data.transform(engine, false, encrypted, plain, 191, true), 0);
    }
}

TEST_F(Offload, Cipher)
{
    ASSERT_NO_FATAL_FAILURE(prepare_sec(Algorithm::Cipher));
    for (const auto *cipher : {EVP_aes_256_cbc(), EVP_sm4_ofb()}) {
        CipherData data(cipher);
        Bytes input(4096), ref, encrypted;
        ASSERT_TRUE(data.randomize(input));
        ASSERT_EQ(data.transform(nullptr, true, input, ref, input.size(), false), 1);
        ASSERT_EQ(lite::operation("cipher", [&] {
            return data.transform(engine, true, input, encrypted, input.size(), false);
        }), 1);
        ASSERT_EQ(encrypted, ref);
    }
}

TEST_F(Offload, Sm4Switch)
{
    ASSERT_NO_FATAL_FAILURE(prepare_sec(Algorithm::Cipher));
    CipherData data(EVP_sm4_cbc());
    Bytes input(4096), ref, output;
    ASSERT_TRUE(data.randomize(input));
    ASSERT_EQ(data.transform(nullptr, true, input, ref, input.size(), false), 1);
    auto encrypt = [&] { return data.transform(engine, true, input, output, input.size(), false); };
    ASSERT_EQ(ENGINE_ctrl_cmd_string(engine, "KAE_CMD_ENABLE_SM4", "0", 0), 1);
    int result = lite::operation("cipher", encrypt, lite::Path::Software);
    ASSERT_EQ(ENGINE_ctrl_cmd_string(engine, "KAE_CMD_ENABLE_SM4", "1", 0), 1);
    ASSERT_EQ(result, 1);
    ASSERT_EQ(output, ref);
    ASSERT_EQ(lite::operation("cipher", encrypt), 1);
    ASSERT_EQ(output, ref);
}
#endif
