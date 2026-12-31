#include "testsuit_common.h"

class DigestAsyncTest : public DigestTest, public testing::WithParamInterface<AlgorithmParam>
{
public:
    static std::vector<AlgorithmParam> GenerateData()
    {
        std::vector<AlgorithmParam> params;
#ifdef KAE_920LITE
        const auto &names = lite::digests;
#else
        const char *names[] = {"sm3", "md5"};
#endif
        for (const char *name : names) {
            for (int length : {1024, 2048, 512 * 1024, 513 * 1024, 513})
                params.push_back({name, length});
        }
        params.push_back({names[1], 192});
        return params;
    }

protected:
    const EVP_MD *md = nullptr;

    void SetUp() override
    {
        ASSERT_NO_FATAL_FAILURE(DigestTest::SetUp());
        md = EVP_get_digestbyname(GetParam().name);
        ASSERT_NE(md, nullptr) << "Unknown digest " << GetParam().name;
    }

    void check_sync(int length)
    {
        Bytes input(length), reference, output;
        ASSERT_EQ(RAND_bytes(input.data(), length), 1);
        ASSERT_EQ(digest_message(nullptr, md, input, length, reference), 1);
        for (int i = 0; i < 500; ++i) {
            ASSERT_EQ(digest_message(engine, md, input, length, output), 1);
            ASSERT_EQ(output, reference);
        }
    }

    void check_async(bool async_reference, bool toggle = false)
    {
        const int length = GetParam().length;
        Bytes input(length), reference, output;
        ASSERT_EQ(RAND_bytes(input.data(), length), 1);
        auto software = [&] { return digest_message(nullptr, md, input, length, reference); };
        auto hardware = [&] { return digest_message(engine, md, input, length, output); };
        ASSERT_EQ(async_reference ? run_async_job(software) : software(), 1);
        if (toggle) {
            ASSERT_EQ(ENGINE_ctrl_cmd_string(engine, "KAE_CMD_ENABLE_ASYNC", "0", 0), 1);
            int result = run_async_job(hardware);
            // Restore the switch before any assertion can return from this test.
            ASSERT_EQ(ENGINE_ctrl_cmd_string(engine, "KAE_CMD_ENABLE_ASYNC", "1", 0), 1);
            ASSERT_EQ(result, 1);
            ASSERT_EQ(output, reference);
        }
        ASSERT_EQ(run_async_job(hardware), 1);
        ASSERT_EQ(output.size(), reference.size());
        ASSERT_EQ(output, reference);
    }
};

INSTANTIATE_TEST_SUITE_P(InitDigestAsyncTestData, DigestAsyncTest,
                         ::testing::ValuesIn(DigestAsyncTest::GenerateData()), algorithm_case_name);

TEST_P(DigestAsyncTest, sync_digest_test)
{
    check_sync(GetParam().length);
}

TEST_P(DigestAsyncTest, sync_dgest_multi_thread_a_test)
{
    check_sync(GetParam().length + 1);
    check_sync(GetParam().length - 1);
}

TEST_P(DigestAsyncTest, sync_dgest_multi_thread_test)
{
    auto worker = [this](int) { check_sync(GetParam().length); };
#ifdef KAE_920LITE
    run_parallel(worker);
#else
    run_in_threads(10, worker);
#endif
}

TEST_P(DigestAsyncTest, sync_and_async_digest_test)
{
    check_async(false);
}

TEST_P(DigestAsyncTest, async_digest_test)
{
    check_async(true);
}

TEST_P(DigestAsyncTest, enable_async_digest_test)
{
    check_async(true, true);
}

#ifdef KAE_920LITE
#include <openssl/hmac.h>

class DigestBoundary : public DigestTest, public testing::WithParamInterface<const char *> {};

INSTANTIATE_TEST_SUITE_P(KAE920Lite, DigestBoundary, testing::ValuesIn(lite::digests), lite::parameter_name);

TEST_P(DigestBoundary, ThresholdAndCache)
{
    const auto *md = EVP_get_digestbyname(GetParam());
    ASSERT_NE(md, nullptr);
    for (int length : {0, 511, 512, 513, 4095, 4096, 4097, 16383, 16384, 16385, 524287, 524288, 524289}) {
        SCOPED_TRACE(length);
        Bytes input(length), ref, output;
        if (length) {
            ASSERT_EQ(RAND_bytes(input.data(), length), 1);
        }
        ASSERT_EQ(digest_message(nullptr, md, input, length + 1, ref), 1);
        for (int chunk : {257, length + 1}) {
            ASSERT_EQ(digest_message(engine, md, input, chunk, output), 1);
            ASSERT_EQ(output, ref);
        }
    }
}

TEST_P(DigestBoundary, CopyWithIndependentSuffixes)
{
    ASSERT_NO_FATAL_FAILURE(prepare_sec(Algorithm::Digest, 2));
    const auto *md = EVP_get_digestbyname(GetParam());
    ASSERT_NE(md, nullptr);
    for (int length : {511, 4096, 4097, 16384, 16385, 524289}) {
        SCOPED_TRACE(length);
        Bytes input(length + 1), ref, output(EVP_MAX_MD_SIZE);
        ASSERT_EQ(RAND_bytes(input.data(), length), 1);
        MdContext original(EVP_MD_CTX_new(), EVP_MD_CTX_free);
        MdContext copy(EVP_MD_CTX_new(), EVP_MD_CTX_free);
        ASSERT_TRUE(original && copy);
        ASSERT_EQ(EVP_DigestInit_ex(original.get(), md, engine), 1);
        ASSERT_EQ(EVP_DigestUpdate(original.get(), input.data(), 127), 1);
        ASSERT_EQ(EVP_DigestUpdate(original.get(), input.data() + 127, length - 127), 1);
        ASSERT_EQ(EVP_MD_CTX_copy_ex(copy.get(), original.get()), 1);
        for (auto *ctx : {copy.get(), original.get()}) {
            input.back() = ctx == original.get() ? 'A' : 'B';
            ASSERT_EQ(EVP_DigestUpdate(ctx, &input.back(), 1), 1);
            unsigned int len = 0;
            ASSERT_EQ(EVP_DigestFinal_ex(ctx, output.data(), &len), 1);
            ASSERT_EQ(digest_message(nullptr, md, input, input.size(), ref), 1);
            ASSERT_EQ(len, ref.size());
            EXPECT_EQ(memcmp(output.data(), ref.data(), len), 0);
            if (ctx == copy.get()) copy.reset();
        }
    }
}

static int sign_hmac(ENGINE *engine, const EVP_MD *md, const Bytes &key, const Bytes &input,
                     Bytes &output, bool split)
{
    Pkey pkey(EVP_PKEY_new_mac_key(EVP_PKEY_HMAC, nullptr, key.data(), key.size()), EVP_PKEY_free);
    MdContext ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    if (!pkey || !ctx || EVP_DigestSignInit(ctx.get(), nullptr, md, engine, pkey.get()) != 1)
        return 0;
    output.resize(EVP_MD_size(md));
    size_t length = output.size();
    if (split) {
        size_t half = input.size() / 2;
        if (EVP_DigestSignUpdate(ctx.get(), input.data(), half) != 1 ||
            EVP_DigestSignUpdate(ctx.get(), input.data() + half, input.size() - half) != 1 ||
            EVP_DigestSignFinal(ctx.get(), output.data(), &length) != 1)
            return 0;
    } else {
        size_t required = 0;
        if (EVP_DigestSign(ctx.get(), nullptr, &required, input.data(), input.size()) != 1 ||
            required != length ||
            EVP_DigestSign(ctx.get(), output.data(), &length, input.data(), input.size()) != 1)
            return 0;
    }
    return length == output.size();
}

static void check_hmac(ENGINE *engine, const EVP_MD *md, int keylen, bool split, lite::Path path,
                       const Bytes &input = Bytes(4097, 0x31))
{
    SCOPED_TRACE(keylen);
    Bytes key(keylen, 0x5a), ref(EVP_MAX_MD_SIZE), output;
    unsigned int len = 0;
    ASSERT_NE(HMAC(md, key.data(), key.size(), input.data(), input.size(), ref.data(), &len), nullptr);
    ref.resize(len);
    ASSERT_EQ(lite::operation("hmac", [&] {
        return sign_hmac(engine, md, key, input, output, split);
    }, path), 1);
    EXPECT_EQ(output, ref);
}

TEST_F(Offload, DigestRequestLimit)
{
    ASSERT_NO_FATAL_FAILURE(prepare_sec(Algorithm::Digest));
    // Exercise the 4 KiB request limit and the original 16 KiB failure cases.
    for (int length : {4095, 4096, 4097, 8192, 16383, 16384, 16385, 2 * 16384, 64 * 1024, 513 * 1024}) {
        SCOPED_TRACE(length);
        Bytes input(length), ref, output;
        ASSERT_EQ(RAND_bytes(input.data(), length), 1);
        for (auto path : {lite::Path::Sync, lite::Path::Async}) {
            SCOPED_TRACE(path == lite::Path::Sync ? "sync" : "async");
            for (const auto *md : {EVP_sm3(), EVP_sha256()}) {
                SCOPED_TRACE(EVP_MD_name(md));
                ASSERT_EQ(digest_message(nullptr, md, input, length, ref), 1);
                ASSERT_EQ(lite::operation("digest", [&] {
                    return digest_message(engine, md, input, length, output);
                }, path), 1);
                ASSERT_EQ(output, ref);
            }
            check_hmac(engine, EVP_sm3(), 16, false, path, input);
        }
    }
}

TEST_F(Offload, HmacSm3)
{
    ASSERT_NO_FATAL_FAILURE(prepare_sec(Algorithm::Digest));
    for (int keylen : {1, 64})
        check_hmac(engine, EVP_sm3(), keylen, false, lite::Path::Async);
}

TEST_F(Offload, HmacFallback)
{
    check_hmac(engine, EVP_sm3(), 65, false, lite::Path::Software);
    check_hmac(engine, EVP_sm3(), 64, true, lite::Path::Software);
    check_hmac(engine, EVP_sha256(), 16, false, lite::Path::Software);
}

TEST_P(DigestBoundary, HmacUpdateThenDigestSign)
{
    const auto *md = EVP_get_digestbyname(GetParam());
    ASSERT_NE(md, nullptr);
    // Without a digest device the engine exposes OpenSSL's own HMAC method.
    const bool kae_hmac = ENGINE_get_pkey_meth(engine, EVP_PKEY_HMAC) != EVP_PKEY_meth_find(EVP_PKEY_HMAC);
    for (int keylen : {16, 65}) {
        SCOPED_TRACE(keylen);
        Bytes key(keylen, 0x5a), input(129, 0x31);
        Pkey pkey(EVP_PKEY_new_mac_key(EVP_PKEY_HMAC, nullptr, key.data(), key.size()), EVP_PKEY_free);
        MdContext ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
        ASSERT_TRUE(pkey && ctx);
        for (int prefix : {0x41, 0x42}) {
            SCOPED_TRACE(prefix);
            input[0] = prefix;
            ASSERT_EQ(EVP_DigestSignInit(ctx.get(), nullptr, md, engine, pkey.get()), 1);
            ASSERT_EQ(EVP_DigestSignUpdate(ctx.get(), input.data(), 1), 1);
            ASSERT_EQ(EVP_DigestSignUpdate(ctx.get(), input.data() + 1, 63), 1);
            MdContext copy(EVP_MD_CTX_new(), EVP_MD_CTX_free);
            ASSERT_TRUE(copy);
            ASSERT_EQ(EVP_MD_CTX_copy_ex(copy.get(), ctx.get()), 1);
            for (auto *signer : {ctx.get(), copy.get()}) {
                const size_t tail = signer == ctx.get() ? input.size() - 64 : 0;
                Bytes ref(EVP_MAX_MD_SIZE), output(EVP_MD_size(md));
                unsigned int n = 0;
                ASSERT_NE(HMAC(md, key.data(), key.size(), input.data(), 64 + tail, ref.data(), &n), nullptr);
                ref.resize(n);
                size_t len = 0;
                ASSERT_EQ(EVP_DigestSign(signer, nullptr, &len, input.data() + 64, tail), 1);
                ASSERT_EQ(len, output.size());
                if (kae_hmac) {
                    size_t short_len = len - 1;
                    ASSERT_EQ(EVP_DigestSign(signer, output.data(), &short_len, input.data() + 64, tail), 0);
                }
                ASSERT_EQ(EVP_DigestSign(signer, output.data(), &len, input.data() + 64, tail), 1);
                EXPECT_EQ(len, ref.size());
                EXPECT_EQ(output, ref);
            }
        }
    }
}

TEST_F(Offload, HmacContinueAfterDigestSign)
{
    ASSERT_NO_FATAL_FAILURE(prepare_sec(Algorithm::Digest));
    Bytes key(16, 0x5a), input(4097, 0x31), ref(EVP_MAX_MD_SIZE), output(EVP_MD_size(EVP_sm3()));
    Pkey pkey(EVP_PKEY_new_mac_key(EVP_PKEY_HMAC, nullptr, key.data(), key.size()), EVP_PKEY_free);
    MdContext ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    ASSERT_TRUE(pkey && ctx);
    ASSERT_EQ(EVP_DigestSignInit(ctx.get(), nullptr, EVP_sm3(), engine, pkey.get()), 1);
    MdContext once(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    ASSERT_TRUE(once);
    ASSERT_EQ(EVP_MD_CTX_copy_ex(once.get(), ctx.get()), 1);
    EVP_MD_CTX_set_flags(once.get(), EVP_MD_CTX_FLAG_FINALISE);
    const size_t first = 1024;
    size_t len = output.size();
    ASSERT_EQ(lite::operation("hmac", [&] {
        return EVP_DigestSign(ctx.get(), output.data(), &len, input.data(), first);
    }), 1);
    unsigned int n = 0;
    ASSERT_NE(HMAC(EVP_sm3(), key.data(), key.size(), input.data(), first, ref.data(), &n), nullptr);
    ASSERT_EQ(len, n);
    ASSERT_EQ(memcmp(output.data(), ref.data(), n), 0);
    ASSERT_EQ(EVP_DigestSignUpdate(ctx.get(), input.data() + first, 1), 1);
    ASSERT_EQ(lite::operation("hmac", [&] {
        return EVP_DigestSign(ctx.get(), output.data(), &len, input.data() + first + 1, input.size() - first - 1);
    }, lite::Path::Software), 1);
    ASSERT_NE(HMAC(EVP_sm3(), key.data(), key.size(), input.data(), input.size(), ref.data(), &n), nullptr);
    ASSERT_EQ(len, n);
    EXPECT_EQ(memcmp(output.data(), ref.data(), n), 0);
    ASSERT_EQ(lite::operation("hmac", [&] {
        return EVP_DigestSign(once.get(), output.data(), &len, input.data(), input.size());
    }), 1);
    ASSERT_EQ(len, n);
    EXPECT_EQ(memcmp(output.data(), ref.data(), n), 0);
}

TEST_F(Offload, DigestAndHmacIsolation)
{
    ASSERT_NO_FATAL_FAILURE(prepare_sec(Algorithm::Digest));
    Bytes input(4097, 0x31), ref, output;
    for (const auto *md : {EVP_sm3(), EVP_sha256(), EVP_sm3()}) {
        ASSERT_EQ(digest_message(nullptr, md, input, input.size(), ref), 1);
        ASSERT_EQ(lite::operation("digest", [&] {
            return digest_message(engine, md, input, input.size(), output);
        }), 1);
        ASSERT_EQ(output, ref);
        check_hmac(engine, EVP_sm3(), 16, false, lite::Path::Async);
    }
}

TEST_F(Offload, DigestSwitches)
{
    ASSERT_NO_FATAL_FAILURE(prepare_sec(Algorithm::Digest));
    Bytes input(4096, 0x45), ref, output;
    ASSERT_EQ(digest_message(nullptr, EVP_sm3(), input, input.size(), ref), 1);
    auto digest = [&] { return digest_message(engine, EVP_sm3(), input, input.size(), output); };
    for (const char *cmd : {"KAE_CMD_ENABLE_SM3", "KAE_CMD_ENABLE_ASYNC"}) {
        SCOPED_TRACE(cmd);
        ASSERT_EQ(ENGINE_ctrl_cmd_string(engine, cmd, "0", 0), 1);
        int result = !strcmp(cmd, "KAE_CMD_ENABLE_SM3")
            ? lite::operation("digest", digest, lite::Path::Software)
            : lite::operation("digest", [&] { return run_async_job(digest); }, lite::Path::Sync);
        ASSERT_EQ(ENGINE_ctrl_cmd_string(engine, cmd, "1", 0), 1);
        ASSERT_EQ(result, 1);
        ASSERT_EQ(output, ref);
        ASSERT_EQ(lite::operation("digest", digest), 1);
        ASSERT_EQ(output, ref);
    }
}
#endif
