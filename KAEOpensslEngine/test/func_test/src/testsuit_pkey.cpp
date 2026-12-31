// SPDX-License-Identifier: Apache-2.0
#include "testsuit_common.h"

namespace {
using EcKey = std::unique_ptr<EC_KEY, decltype(&EC_KEY_free)>;

Pkey new_key(int curve)
{
    EcKey ec(EC_KEY_new_by_curve_name(curve), EC_KEY_free);
    Pkey key(EVP_PKEY_new(), EVP_PKEY_free);
    if (!ec || !key || EC_KEY_generate_key(ec.get()) != 1 ||
        EVP_PKEY_set1_EC_KEY(key.get(), ec.get()) != 1 ||
        (curve == NID_sm2 && EVP_PKEY_set_alias_type(key.get(), EVP_PKEY_SM2) != 1))
        key.reset();
    return key;
}

int signature(ENGINE *engine, EVP_PKEY *key, const EVP_MD *md, const Bytes &hash,
              Bytes &sig, bool sign)
{
    PkeyContext ctx(EVP_PKEY_CTX_new(key, engine), EVP_PKEY_CTX_free);
    if (!ctx || (sign ? EVP_PKEY_sign_init(ctx.get()) : EVP_PKEY_verify_init(ctx.get())) <= 0 ||
        EVP_PKEY_CTX_set_signature_md(ctx.get(), md) <= 0)
        return -1;
    if (!sign)
        return EVP_PKEY_verify(ctx.get(), sig.data(), sig.size(), hash.data(), hash.size());
    size_t len = 0;
    if (EVP_PKEY_sign(ctx.get(), nullptr, &len, hash.data(), hash.size()) != 1 ||
        !len || len > static_cast<size_t>(EVP_PKEY_size(key)))
        return -1;
    sig.resize(len);
    if (EVP_PKEY_sign(ctx.get(), sig.data(), &len, hash.data(), hash.size()) != 1 ||
        !len || len > sig.size())
        return -1;
    sig.resize(len);
    return 1;
}

void check_signatures(ENGINE *engine, int curve, const EVP_MD *md)
{
    auto key = new_key(curve);
    ASSERT_NE(key, nullptr);
    EC_KEY *ec = EVP_PKEY_get0_EC_KEY(key.get());
    ASSERT_NE(ec, nullptr);
    const auto *original = EC_KEY_get_method(ec);
    ASSERT_EQ(original, EC_KEY_OpenSSL());
    Bytes hash(EVP_MD_size(md), 0x31), sig;
    for (bool engine_signs : {true, false}) {
        ENGINE *signer = engine_signs ? engine : nullptr;
        ENGINE *verifier = engine_signs ? nullptr : engine;
        ASSERT_EQ(signature(signer, key.get(), md, hash, sig, true), 1);
        ASSERT_EQ(EC_KEY_get_method(ec), original);
        ASSERT_EQ(signature(verifier, key.get(), md, hash, sig, false), 1);
        hash[0] ^= 1;
        EXPECT_EQ(signature(verifier, key.get(), md, hash, sig, false), 0);
        hash[0] ^= 1;
        ERR_clear_error();
        ASSERT_EQ(signature(verifier, key.get(), md, hash, sig, false), 1);
        ASSERT_EQ(EC_KEY_get_method(ec), original);
    }
}

const EVP_MD *ecdsa_digest(int curve)
{
    return curve == NID_secp521r1 ? EVP_sha512() :
           curve == NID_secp384r1 ? EVP_sha384() : EVP_sha256();
}

class SignatureQueueTest : public QueueTest {
protected:
    void check_signature_queues(Algorithm algorithm, Scenario scenario)
    {
        check_queues(algorithm, scenario, [this, algorithm](int id) {
            const bool sm2 = algorithm == Algorithm::Sm2;
            constexpr size_t curve_count = sizeof(lite::curves) / sizeof(lite::curves[0]);
            const int curve = sm2 ? NID_sm2 : lite::curves[id % curve_count];
            const EVP_MD *md = sm2 ? EVP_sm3() : ecdsa_digest(curve);
            auto key = new_key(curve);
            ASSERT_NE(key, nullptr);
            Bytes hash(EVP_MD_size(md), 0x31), sig;
            hash[0] = static_cast<unsigned char>(id + 1);
            for (int i = 0; i < 100; ++i) {
                hash[1] = static_cast<unsigned char>(i);
                ASSERT_EQ(signature(engine, key.get(), md, hash, sig, true), 1);
                ASSERT_EQ(signature(engine, key.get(), md, hash, sig, false), 1);
            }
        });
    }
};

using Sm2MultithreadQueueTestGroup = SignatureQueueTest;
using EcdsaMultithreadQueueTestGroup = SignatureQueueTest;

TEST_F(Sm2MultithreadQueueTestGroup, Sm2MultiTaskQueueMultiplexing)
{
    check_signature_queues(Algorithm::Sm2, Scenario::Reuse);
}

TEST_F(Sm2MultithreadQueueTestGroup, Sm2MultiTaskQueueRelease)
{
    check_signature_queues(Algorithm::Sm2, Scenario::Release);
}

TEST_F(EcdsaMultithreadQueueTestGroup, EcdsaMultiTaskQueueMultiplexing)
{
    check_signature_queues(Algorithm::Ecdsa, Scenario::Reuse);
}

TEST_F(EcdsaMultithreadQueueTestGroup, EcdsaMultiTaskQueueRelease)
{
    check_signature_queues(Algorithm::Ecdsa, Scenario::Release);
}

class EcdsaTest : public LiteTest, public testing::WithParamInterface<int> {};
INSTANTIATE_TEST_SUITE_P(KAE920Lite, EcdsaTest, testing::ValuesIn(lite::curves),
    [](const testing::TestParamInfo<int> &p) {
        return p.param == NID_secp521r1 ? "P521" : (p.param == NID_secp384r1 ? "P384" : "P256");
    });

TEST_P(EcdsaTest, EvpInteroperability)
{
    check_signatures(engine, GetParam(), ecdsa_digest(GetParam()));
}

TEST_P(EcdsaTest, LongDigestAndInvalidSignature)
{
    ASSERT_NE(ENGINE_get_EC(engine), nullptr) << "ECDSA queue unavailable";
    auto key = new_key(GetParam());
    ASSERT_NE(key, nullptr);
    EC_KEY *sw = EVP_PKEY_get0_EC_KEY(key.get());
    EcKey hw(EC_KEY_dup(sw), EC_KEY_free);
    ASSERT_NE(hw, nullptr);
    ASSERT_EQ(EC_KEY_set_method(hw.get(), ENGINE_get_EC(engine)), 1);
    Bytes hash(66, 0x89), sig(ECDSA_size(hw.get()));
    unsigned int len = 0;
    ASSERT_EQ(ECDSA_sign(0, hash.data(), hash.size(), sig.data(), &len, hw.get()), 1);
    ASSERT_GT(len, 0u);
    ASSERT_LE(len, sig.size());
    ASSERT_EQ(ECDSA_verify(0, hash.data(), hash.size(), sig.data(), len, sw), 1);
    ASSERT_EQ(ECDSA_sign(0, hash.data(), hash.size(), sig.data(), &len, sw), 1);
    ASSERT_GT(len, 0u);
    ASSERT_LE(len, sig.size());
    ASSERT_EQ(ECDSA_verify(0, hash.data(), hash.size(), sig.data(), len, hw.get()), 1);
    sig[len - 1] ^= 1;
    EXPECT_NE(ECDSA_verify(0, hash.data(), hash.size(), sig.data(), len, hw.get()), 1);
    EXPECT_EQ(EC_KEY_get_method(sw), EC_KEY_OpenSSL());
}

class Sm2Test : public LiteTest {};

TEST_F(Sm2Test, PrehashedSignatures)
{
    check_signatures(engine, NID_sm2, EVP_sm3());
}

// Set the SM2 identity before DigestSignInit/DigestVerifyInit computes Z.
// EVP_MD_CTX borrows the explicitly supplied EVP_PKEY_CTX.
int sm2_message(ENGINE *engine, EVP_PKEY *key, const char *id, const Bytes &msg,
                Bytes &sig, bool sign)
{
    PkeyContext pctx(EVP_PKEY_CTX_new(key, engine), EVP_PKEY_CTX_free);
    MdContext ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    if (!ctx || !pctx || EVP_PKEY_CTX_set1_id(pctx.get(), id, strlen(id)) <= 0)
        return -1;
    EVP_MD_CTX_set_pkey_ctx(ctx.get(), pctx.get());
    if (!sign) {
        if (EVP_DigestVerifyInit(ctx.get(), nullptr, EVP_sm3(), nullptr, key) != 1 ||
            EVP_DigestVerifyUpdate(ctx.get(), msg.data(), msg.size()) != 1)
            return -1;
        return EVP_DigestVerifyFinal(ctx.get(), sig.data(), sig.size());
    }
    size_t size = EVP_PKEY_size(key);
    sig.resize(size);
    if (EVP_DigestSignInit(ctx.get(), nullptr, EVP_sm3(), nullptr, key) != 1 ||
        EVP_DigestSignUpdate(ctx.get(), msg.data(), msg.size()) != 1 ||
        EVP_DigestSignFinal(ctx.get(), sig.data(), &size) != 1 || !size || size > sig.size())
        return -1;
    sig.resize(size);
    return 1;
}

TEST_F(Sm2Test, CustomIdentity)
{
    auto key = new_key(NID_sm2);
    ASSERT_NE(key, nullptr);
    Bytes msg(513, 0x35), sig;
    for (bool engine_signs : {false, true}) {
        ENGINE *signer = engine_signs ? engine : nullptr;
        ENGINE *verifier = engine_signs ? nullptr : engine;
        ASSERT_EQ(sm2_message(signer, key.get(), "kae-920lite", msg, sig, true), 1);
        ASSERT_EQ(sm2_message(verifier, key.get(), "kae-920lite", msg, sig, false), 1);
        EXPECT_EQ(sm2_message(verifier, key.get(), "another-id", msg, sig, false), 0);
        ERR_clear_error();
        EXPECT_EQ(sm2_message(verifier, key.get(), "kae-920lite", msg, sig, false), 1);
    }
}

class Sm2Cipher : public LiteTest, public testing::WithParamInterface<int> {};
INSTANTIATE_TEST_SUITE_P(KAE920Lite, Sm2Cipher, testing::Values(511, 512, 513),
    [](const testing::TestParamInfo<int> &p) { return "Bytes" + std::to_string(p.param); });

TEST_P(Sm2Cipher, InteroperabilityAndRecovery)
{
    auto key = new_key(NID_sm2);
    ASSERT_NE(key, nullptr);
    Bytes input(GetParam());
    ASSERT_EQ(RAND_bytes(input.data(), input.size()), 1);
    for (bool engine_encrypts : {true, false}) {
        SCOPED_TRACE(engine_encrypts);
        PkeyContext enc(EVP_PKEY_CTX_new(key.get(), engine_encrypts ? engine : nullptr), EVP_PKEY_CTX_free);
        PkeyContext dec(EVP_PKEY_CTX_new(key.get(), engine_encrypts ? nullptr : engine), EVP_PKEY_CTX_free);
        ASSERT_TRUE(enc && dec);
        ASSERT_GT(EVP_PKEY_encrypt_init(enc.get()), 0);
        size_t size = 0;
        ASSERT_EQ(EVP_PKEY_encrypt(enc.get(), nullptr, &size, input.data(), input.size()), 1);
        ASSERT_GT(size, input.size());
        Bytes encrypted(size);
        ASSERT_EQ(EVP_PKEY_encrypt(enc.get(), encrypted.data(), &size, input.data(), input.size()), 1);
        ASSERT_GT(size, input.size());
        ASSERT_LE(size, encrypted.size());
        encrypted.resize(size);
        ASSERT_GT(EVP_PKEY_decrypt_init(dec.get()), 0);
        ASSERT_EQ(EVP_PKEY_decrypt(dec.get(), nullptr, &size, encrypted.data(), encrypted.size()), 1);
        ASSERT_GE(size, input.size());
        Bytes output(size);
        // Modify C2 without changing the ASN.1 structure. Reuse the decrypt context.
        encrypted.back() ^= 1;
        EXPECT_LE(EVP_PKEY_decrypt(dec.get(), output.data(), &size, encrypted.data(), encrypted.size()), 0);
        ERR_clear_error();
        encrypted.back() ^= 1;
        size = output.size();
        ASSERT_EQ(EVP_PKEY_decrypt(dec.get(), output.data(), &size, encrypted.data(), encrypted.size()), 1);
        ASSERT_EQ(size, input.size());
        output.resize(size);
        ASSERT_EQ(output, input);
    }
}

void async_signatures(ENGINE *engine, int curve, const EVP_MD *md, const char *family, lite::Path path)
{
    SCOPED_TRACE(curve);
    auto key = new_key(curve);
    ASSERT_NE(key, nullptr);
    Bytes hash(EVP_MD_size(md), 0x85), sig;
    ASSERT_EQ(lite::operation(family, [&] {
        return signature(engine, key.get(), md, hash, sig, true);
    }, path), 1);
    ASSERT_EQ(signature(nullptr, key.get(), md, hash, sig, false), 1);
    ASSERT_EQ(signature(nullptr, key.get(), md, hash, sig, true), 1);
    ASSERT_EQ(lite::operation(family, [&] {
        return signature(engine, key.get(), md, hash, sig, false);
    }, path), 1);
}

TEST_F(Offload, Sm2)
{
    async_signatures(engine, NID_sm2, EVP_sm3(), "sm2", lite::Path::Async);
}

TEST_F(Offload, Ecdsa)
{
    ASSERT_NE(ENGINE_get_EC(engine), nullptr) << "ECDSA queue unavailable";
    for (int curve : lite::curves)
        async_signatures(engine, curve, EVP_sha256(), "ecdsa", lite::Path::Async);
}

TEST_F(Offload, EcdsaFallback)
{
    async_signatures(engine, NID_secp256k1, EVP_sha256(), "ecdsa", lite::Path::Software);
}
} // namespace
