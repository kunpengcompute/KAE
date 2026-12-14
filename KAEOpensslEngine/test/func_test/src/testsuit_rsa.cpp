#include "testsuit_common.h"

namespace {
using RsaKey = std::unique_ptr<RSA, decltype(&RSA_free)>;
#ifdef KAE_920LITE
using Number = std::unique_ptr<BIGNUM, decltype(&BN_clear_free)>;
#endif
} // namespace

class RsaTestGroup : public testing::Test
{
protected:
    std::unique_ptr<ENGINE, decltype(&ENGINE_free)> engine{nullptr, ENGINE_free};

    void SetUp() override
    {
        engine.reset(ENGINE_by_id("kae"));
        ASSERT_NE(engine, nullptr);
    }

    void check_low_level(bool private_encrypt)
    {
        RsaKey key(RSA_new_method(engine.get()), RSA_free);
        ASSERT_NE(key, nullptr);
        ASSERT_TRUE(generate_rsa(key.get(), 2048));
        unsigned char input[] = "000056789";
        Bytes encrypted(RSA_size(key.get())), plain(encrypted.size());
        auto encrypt = private_encrypt ? RSA_private_encrypt : RSA_public_encrypt;
        auto decrypt = private_encrypt ? RSA_public_decrypt : RSA_private_decrypt;
        int len = encrypt(sizeof(input) - 1, input, encrypted.data(), key.get(), RSA_PKCS1_PADDING);
        ASSERT_EQ(len, RSA_size(key.get()));
        len = decrypt(len, encrypted.data(), plain.data(), key.get(), RSA_PKCS1_PADDING);
        ASSERT_EQ(len, static_cast<int>(sizeof(input) - 1));
        EXPECT_EQ(memcmp(plain.data(), input, len), 0);
    }

    void check_evp(bool generate_with_engine)
    {
        RsaKey rsa(RSA_new_method(generate_with_engine ? engine.get() : nullptr), RSA_free);
        ASSERT_NE(rsa, nullptr);
        ASSERT_TRUE(generate_rsa(rsa.get(), 1024));

        // ASN.1 duplication does not preserve the source method. Check the keys
        // used in the final EVP operations, including the imported-key case.
        RsaKey pub(RSAPublicKey_dup(rsa.get()), RSA_free);
        RsaKey priv(RSAPrivateKey_dup(rsa.get()), RSA_free);
        std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> public_key(EVP_PKEY_new(), EVP_PKEY_free);
        std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> private_key(EVP_PKEY_new(), EVP_PKEY_free);
        ASSERT_TRUE(pub && priv && public_key && private_key);
        const RSA_METHOD *method = ENGINE_get_RSA(engine.get());
        ASSERT_NE(method, nullptr);
        ASSERT_EQ(RSA_set_method(pub.get(), method), 1);
        ASSERT_EQ(RSA_set_method(priv.get(), method), 1);
        ASSERT_EQ(EVP_PKEY_set1_RSA(public_key.get(), pub.get()), 1);
        ASSERT_EQ(EVP_PKEY_set1_RSA(private_key.get(), priv.get()), 1);
        ASSERT_EQ(RSA_get_method(EVP_PKEY_get0_RSA(public_key.get())), method);
        ASSERT_EQ(RSA_get_method(EVP_PKEY_get0_RSA(private_key.get())), method);

        unsigned char input[] = "123456789";
        Bytes data(RSA_size(rsa.get())), plain(data.size());
        size_t size = data.size(), length = plain.size();
        ASSERT_EQ(evp_encrypt(public_key.get(), data.data(), &size, input, engine.get()), 1);
        ASSERT_EQ(size, data.size());
        ASSERT_EQ(evp_decrypt(private_key.get(), plain.data(), &length, data.data(), size, engine.get()), 1);
        ASSERT_EQ(length, sizeof(input) - 1);
        EXPECT_EQ(memcmp(plain.data(), input, length), 0);
        size = data.size();
        ASSERT_EQ(evp_sign(private_key.get(), data.data(), &size, input, engine.get()), 1);
        ASSERT_EQ(size, data.size());
        EXPECT_EQ(evp_verify(public_key.get(), input, length, data.data(), size, engine.get()), 1);
    }
};

TEST_F(RsaTestGroup, case0)
{
    RsaKey rsa(RSA_new_method(engine.get()), RSA_free);
    ASSERT_NE(rsa, nullptr);
    ASSERT_TRUE(generate_rsa(rsa.get(), 1024));
}

TEST_F(RsaTestGroup, case1) { check_low_level(false); }
TEST_F(RsaTestGroup, case2) { check_low_level(true); }
TEST_F(RsaTestGroup, case3) { check_evp(true); }
TEST_F(RsaTestGroup, case4) { check_evp(false); }

// Keep the existing Kunpeng test names and stress counts.
static void check_padding(int bit, int padding, int overhead)
{
    SCOPED_TRACE(bit);
    Bytes input(bit / 8 - overhead, 'a');
    input[input.size() / 2] = 0; // Include an embedded zero at the maximum input length.
    int iterations = 1;
    if (padding == RSA_PKCS1_OAEP_PADDING)
        iterations = bit == 1024 ? 250 : (bit == 4096 ? 1 : 5);
    for (int i = 0; i < iterations; ++i)
        ASSERT_EQ(rsa_various_padding_mode(bit, input, padding), 1);
}

#ifndef KAE_920LITE
TEST_F(RsaTestGroup, case5)
{
    for (int bit : {1024, 2048, 3072, 4096})
        check_padding(bit, RSA_NO_PADDING, 0);
}

TEST_F(RsaTestGroup, case6)
{
    for (int bit : {1024, 2048, 3072, 4096})
        check_padding(bit, RSA_PKCS1_OAEP_PADDING, 42);
}

TEST_F(RsaTestGroup, case7)
{
    const Bytes input(9, 0x31);
    EXPECT_EQ(rsa_various_padding_mode(1020, input, RSA_PKCS1_PADDING), 1);
    for (int bit : {1024, 2048, 3072, 4096})
        check_padding(bit, RSA_PKCS1_PADDING, 11);
}
#else
class RsaSize : public LiteTest, public testing::WithParamInterface<int> {};
INSTANTIATE_TEST_SUITE_P(KAE920Lite, RsaSize, testing::ValuesIn(lite::rsa_bits),
    [](const testing::TestParamInfo<int> &p) { return "Bits" + std::to_string(p.param); });

TEST_P(RsaSize, NoPadding) { check_padding(GetParam(), RSA_NO_PADDING, 0); }
TEST_P(RsaSize, Oaep) { check_padding(GetParam(), RSA_PKCS1_OAEP_PADDING, 42); }
TEST_P(RsaSize, Pkcs1) { check_padding(GetParam(), RSA_PKCS1_PADDING, 11); }

namespace {
// Import just n, e and d to exercise the non-CRT private operation.
RsaKey plain_private(ENGINE *engine, RSA *source)
{
    RsaKey key(RSA_new_method(engine), RSA_free);
    Number n(BN_dup(RSA_get0_n(source)), BN_clear_free);
    Number e(BN_dup(RSA_get0_e(source)), BN_clear_free);
    Number d(BN_dup(RSA_get0_d(source)), BN_clear_free);
    if (!key || !n || !e || !d || !RSA_set0_key(key.get(), n.get(), e.get(), d.get())) {
        key.reset();
        return key;
    }
    n.release();
    e.release();
    d.release();
    return key;
}

void rsa_interop(RSA *signer, RSA *verifier)
{
    Bytes input(32, 0x59), cipher(RSA_size(signer)), output(cipher.size()), sig(cipher.size());
    int len = RSA_public_encrypt(input.size(), input.data(), cipher.data(), signer, RSA_PKCS1_PADDING);
    ASSERT_EQ(len, RSA_size(signer));
    len = RSA_private_decrypt(len, cipher.data(), output.data(), verifier, RSA_PKCS1_PADDING);
    ASSERT_EQ(len, static_cast<int>(input.size()));
    output.resize(len);
    EXPECT_EQ(output, input);
    unsigned int size = 0;
    ASSERT_EQ(RSA_sign(NID_sha256, input.data(), input.size(), sig.data(), &size, signer), 1);
    ASSERT_EQ(size, sig.size());
    ASSERT_EQ(RSA_verify(NID_sha256, input.data(), input.size(), sig.data(), size, verifier), 1);
    sig.back() ^= 1;
    EXPECT_EQ(RSA_verify(NID_sha256, input.data(), input.size(), sig.data(), size, verifier), 0);
    ERR_clear_error();
}

TEST_P(RsaSize, CrtAndPlainInterop)
{
    RsaKey crt(RSA_new_method(engine), RSA_free);
    ASSERT_NE(crt, nullptr);
    ASSERT_TRUE(generate_rsa(crt.get(), GetParam()));
    ASSERT_NE(RSA_get0_iqmp(crt.get()), nullptr);
    RsaKey software(RSAPrivateKey_dup(crt.get()), RSA_free);
    ASSERT_NE(software, nullptr);
    ASSERT_EQ(RSA_get_method(software.get()), RSA_PKCS1_OpenSSL());
    auto plain = plain_private(engine, crt.get());
    ASSERT_NE(plain, nullptr);
    ASSERT_EQ(RSA_get0_p(plain.get()), nullptr);
    for (auto *key : {crt.get(), plain.get()}) {
        ASSERT_EQ(RSA_get_method(key), ENGINE_get_RSA(engine));
        rsa_interop(key, software.get());
        rsa_interop(software.get(), key);
    }
}

void check_private_path(ENGINE *engine, int bits, bool fallback)
{
    SCOPED_TRACE(bits);
    const RSA_METHOD *method = ENGINE_get_RSA(engine);
    ASSERT_NE(method, nullptr);
    RsaKey crt(RSA_new_method(engine), RSA_free);
    ASSERT_NE(crt, nullptr);
    ASSERT_EQ(RSA_get_method(crt.get()), method);
    ASSERT_EQ(lite::operation("rsa", [&] { return generate_rsa(crt.get(), bits); },
                              fallback ? lite::Path::Software : lite::Path::Sync), 1);
    if (fallback) {
        // hpre_rsa_soft_genkey leaves the key on OpenSSL. Rebind it so CRT
        // signing exercises KAE's private-operation fallback independently.
        ASSERT_EQ(RSA_get_method(crt.get()), RSA_PKCS1_OpenSSL());
        ASSERT_EQ(RSA_set_method(crt.get(), method), 1);
    }
    RsaKey software(RSAPrivateKey_dup(crt.get()), RSA_free);
    auto plain = plain_private(engine, crt.get());
    ASSERT_TRUE(software && plain);
    ASSERT_EQ(RSA_get_method(software.get()), RSA_PKCS1_OpenSSL());
    Bytes hash(32, 0x41), sig(RSA_size(crt.get()));
    for (RSA *key : {crt.get(), plain.get()}) {
        unsigned int len = 0;
        ASSERT_EQ(RSA_get_method(key), method);
        ASSERT_EQ(lite::operation("rsa", [&] {
            return RSA_sign(NID_sha256, hash.data(), hash.size(), sig.data(), &len, key);
        }, fallback ? lite::Path::Software : lite::Path::Async), 1);
        ASSERT_EQ(len, sig.size());
        ASSERT_EQ(RSA_verify(NID_sha256, hash.data(), hash.size(), sig.data(), len, software.get()), 1);
    }
}

TEST_F(Offload, RsaPrivate)
{
    for (int bits : lite::rsa_bits)
        check_private_path(engine, bits, false);
}

void check_rsa_verify(ENGINE *engine, int bits)
{
    SCOPED_TRACE(bits);
    // Match the PKCS#1 v1.5 input used by OpenSSL 1.1.1 speed.
    RsaKey signer(RSA_new(), RSA_free);
    ASSERT_TRUE(generate_rsa(signer.get(), bits));
    RsaKey verifier(RSAPublicKey_dup(signer.get()), RSA_free);
    ASSERT_NE(verifier, nullptr);
    ASSERT_EQ(RSA_set_method(verifier.get(), ENGINE_get_RSA(engine)), 1);
    Bytes digest(36, 0x41), sig(RSA_size(signer.get()));
    unsigned int len = 0;
    ASSERT_EQ(RSA_sign(NID_md5_sha1, digest.data(), digest.size(), sig.data(), &len, signer.get()), 1);
    ASSERT_EQ(len, sig.size());
    auto verify = [&] {
        return RSA_verify(NID_md5_sha1, digest.data(), digest.size(), sig.data(), len, verifier.get());
    };
    for (auto path : {lite::Path::Sync, lite::Path::Async})
        ASSERT_EQ(lite::operation("rsa-verify-f4", verify, path, 1), 1);

    digest[0] ^= 1;
    EXPECT_EQ(verify(), 0);
    ERR_clear_error();
}

TEST_F(Offload, RsaVerify)
{
    for (int bits : lite::rsa_bits)
        ASSERT_NO_FATAL_FAILURE(check_rsa_verify(engine, bits));
}

TEST_F(Offload, Rsa3072Fallback)
{
    check_private_path(engine, 3072, true);
}
} // namespace
#endif

static void check_rsa_fallback()
{
#ifdef KAE_920LITE
    // Start from the engine's RSA method so the 3072-bit fallback is exercised.
    const Bytes input(9, 0x31);
    EXPECT_EQ(rsa_various_padding_mode(3072, input, RSA_PKCS1_PADDING), 1);
#else
    for (int bits : {512, 5120, 6144})
        EXPECT_EQ(rsa_software_and_hardware_switch_mode(bits), 1) << bits;
#endif
}

TEST_F(RsaTestGroup, case8)
{
    check_rsa_fallback();
}

TEST_F(RsaTestGroup, case9)
{
    run_fork_test(check_rsa_fallback);
}
