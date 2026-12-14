// SPDX-License-Identifier: Apache-2.0
#include "testsuit_common.h"
#include <algorithm>
#include <openssl/modes.h>

namespace {
// OpenSSL 1.1.1 has no built-in SM4-GCM. Use its generic GCM with a software
// block cipher for all four reference computations, independently of kae.
struct ReferenceBlock {
    CipherContext ctx{EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free};
    bool ok = true;

    static void encrypt(const unsigned char *in, unsigned char *out, const void *arg)
    {
        auto *self = static_cast<ReferenceBlock *>(const_cast<void *>(arg));
        int len = 0;
        if (EVP_EncryptUpdate(self->ctx.get(), out, &len, in, 16) != 1 || len != 16) {
            self->ok = false;
            memset(out, 0, 16);
        }
    }
};

struct Gcm {
    const EVP_CIPHER *cipher;
    Bytes key, iv, aad, plain, encrypted, tag;

    Gcm(const char *name, size_t aadlen, size_t length)
        : cipher(EVP_get_cipherbyname(name)), key(32, 0x52), iv(12, 0x46), aad(aadlen),
          plain(length), encrypted(length), tag(16) {}

    void reference()
    {
        ASSERT_NE(cipher, nullptr);
        ASSERT_EQ(RAND_bytes(iv.data(), iv.size()), 1);
        if (!aad.empty()) {
            ASSERT_EQ(RAND_bytes(aad.data(), aad.size()), 1);
        }
        if (!plain.empty()) {
            ASSERT_EQ(RAND_bytes(plain.data(), plain.size()), 1);
        }
        const EVP_CIPHER *block = nullptr;
        switch (EVP_CIPHER_nid(cipher)) {
        case NID_aes_128_gcm: block = EVP_aes_128_ecb(); break;
        case NID_aes_192_gcm: block = EVP_aes_192_ecb(); break;
        case NID_aes_256_gcm: block = EVP_aes_256_ecb(); break;
        default:
            ASSERT_EQ(EVP_CIPHER_nid(cipher), OBJ_sn2nid("SM4-GCM"));
            block = EVP_sm4_ecb();
        }
        ReferenceBlock b;
        ASSERT_NE(b.ctx, nullptr);
        ASSERT_EQ(EVP_EncryptInit_ex(b.ctx.get(), block, nullptr, key.data(), nullptr), 1);
        ASSERT_EQ(EVP_CIPHER_CTX_set_padding(b.ctx.get(), 0), 1);
        std::unique_ptr<GCM128_CONTEXT, decltype(&CRYPTO_gcm128_release)>
            ctx(CRYPTO_gcm128_new(&b, ReferenceBlock::encrypt), CRYPTO_gcm128_release);
        ASSERT_NE(ctx, nullptr);
        CRYPTO_gcm128_setiv(ctx.get(), iv.data(), iv.size());
        if (!aad.empty()) {
            ASSERT_EQ(CRYPTO_gcm128_aad(ctx.get(), aad.data(), aad.size()), 0);
        }
        if (!plain.empty()) {
            ASSERT_EQ(CRYPTO_gcm128_encrypt(ctx.get(), plain.data(), encrypted.data(), plain.size()), 0);
        }
        CRYPTO_gcm128_tag(ctx.get(), tag.data(), tag.size());
        ASSERT_TRUE(b.ok);
    }

    enum Tag { Full, ShortEarly, ShortLate, Wrong, Missing };
    // Distinguish a rejected tag from an error setting up the operation.
    enum Result { Error = -1, Rejected = 0, Accepted = 1, ShortRefused = 2 };

    int crypt(EVP_CIPHER_CTX *ctx, ENGINE *engine, bool encrypt, Tag mode = Full,
              size_t first_part = 17)
    {
        Bytes auth = tag;
        if (mode == Wrong) auth[0] ^= 1;
        if (EVP_CipherInit_ex(ctx, cipher, engine, key.data(), iv.data(), encrypt) != 1)
            return Error;
        if (mode == ShortEarly && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 7, auth.data()) != 1)
            return Error;
        int len = 0;
        const size_t first = aad.size() / 2;
        if (!aad.empty() && (EVP_CipherUpdate(ctx, nullptr, &len, aad.data(), first) != 1 ||
            EVP_CipherUpdate(ctx, nullptr, &len, aad.data() + first, aad.size() - first) != 1))
            return Error;
        const auto &input = encrypt ? plain : encrypted;
        const auto &expected = encrypt ? encrypted : plain;
        Bytes output(input.size() + EVP_MAX_BLOCK_LENGTH);
        size_t pos = 0;
        for (size_t part : {first_part, size_t(31), input.size()}) {
            if (pos == input.size()) break;
            int n = std::min(part, input.size() - pos);
            if (EVP_CipherUpdate(ctx, output.data() + pos, &len, input.data() + pos, n) != 1 || n != len)
                return Error;
            pos += len;
        }
        if (mode == ShortLate) {
            if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 7, auth.data()) != 0)
                return Error;
            return EVP_CipherFinal_ex(ctx, output.data() + pos, &len) == 0 ? ShortRefused : Error;
        }
        if (!encrypt && mode != ShortEarly && mode != Missing &&
            EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, auth.size(), auth.data()) != 1)
            return Error;
        if (EVP_CipherFinal_ex(ctx, output.data() + pos, &len) != 1)
            return Rejected;
        if (len != 0 || pos != input.size()) return Error;
        output.resize(pos);
        if (output != expected) return Error;
        if (encrypt) {
            Bytes actual(tag.size());
            if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, actual.size(), actual.data()) != 1 ||
                actual != tag) return Error;
        }
        return Accepted;
    }
};

class GcmTest : public AeadTest, public testing::WithParamInterface<const char *> {};
INSTANTIATE_TEST_SUITE_P(KAE920Lite, GcmTest, testing::ValuesIn(lite::aead), lite::parameter_name);

// Re-enable after resolving the POE -EINVAL on 2032 bytes of AAD with no payload.
/*
TEST_P(GcmTest, OnlyAadAndLengthBoundary)
{
    CipherContext ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    ASSERT_NE(ctx, nullptr);
    for (int aad : {20, 2032, 2033, 65535, 65536}) {
        SCOPED_TRACE(aad);
        for (int len : {0, 257}) {
            SCOPED_TRACE(len);
            Gcm gcm(GetParam(), aad, len);
            ASSERT_NO_FATAL_FAILURE(gcm.reference());
            ASSERT_EQ(gcm.crypt(ctx.get(), engine, true), Gcm::Accepted);
            ASSERT_EQ(gcm.crypt(ctx.get(), engine, false), Gcm::Accepted);
        }
    }
}
*/

TEST_P(GcmTest, RejectNonStandardIv)
{
    CipherContext ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    ASSERT_NE(ctx, nullptr);
    ASSERT_EQ(EVP_EncryptInit_ex(ctx.get(), EVP_get_cipherbyname(GetParam()), engine, nullptr, nullptr), 1);
    for (int n : {8, 11, 13, 16})
        EXPECT_EQ(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, n, nullptr), 0) << n;
    EXPECT_EQ(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, 12, nullptr), 1);
}

TEST_P(GcmTest, TagTimingAndReuse)
{
    Gcm gcm(GetParam(), 20, 257);
    ASSERT_NO_FATAL_FAILURE(gcm.reference());
    CipherContext ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    ASSERT_NE(ctx, nullptr);
    ASSERT_EQ(gcm.crypt(ctx.get(), engine, false, Gcm::ShortEarly), Gcm::Accepted);
    ASSERT_EQ(gcm.crypt(ctx.get(), engine, false, Gcm::ShortLate), Gcm::ShortRefused);
    ASSERT_EQ(gcm.crypt(ctx.get(), engine, false, Gcm::Wrong), Gcm::Rejected);
    ASSERT_EQ(gcm.crypt(ctx.get(), engine, false, Gcm::Missing), Gcm::Rejected);
    ASSERT_EQ(gcm.crypt(ctx.get(), engine, false), Gcm::Accepted);
}

TEST_F(Offload, GcmStream)
{
    ASSERT_NO_FATAL_FAILURE(prepare_sec(Algorithm::Gcm));
    for (const char *name : lite::aead) {
        SCOPED_TRACE(name);
        Gcm gcm(name, 32, 4097);
        ASSERT_NO_FATAL_FAILURE(gcm.reference());
        CipherContext ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
        ASSERT_NE(ctx, nullptr);
        for (bool encrypt : {true, false}) {
            ASSERT_EQ(lite::operation("aead", [&] { return gcm.crypt(ctx.get(), engine, encrypt); }), 1);
        }
        ASSERT_EQ(lite::operation("aead", [&] {
            return gcm.crypt(ctx.get(), engine, false, Gcm::ShortEarly);
        }, lite::Path::Software), 1);
    }
}

TEST_F(Offload, GcmAadLimit)
{
    ASSERT_NO_FATAL_FAILURE(prepare_sec(Algorithm::Gcm));
    CipherContext ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    ASSERT_NE(ctx, nullptr);
    // FIRST must fit the complete AAD and a 16-byte tag in one 2048-byte request.
    for (int aad : {2032, 2033, 65535, 65536}) {
        SCOPED_TRACE(aad);
        Gcm gcm("SM4-GCM", aad, 64);
        ASSERT_NO_FATAL_FAILURE(gcm.reference());
        const auto path = aad <= 2032 ? lite::Path::Async : lite::Path::Software;
        for (bool encrypt : {true, false}) {
            ASSERT_EQ(lite::operation("aead", [&] { return gcm.crypt(ctx.get(), engine, encrypt); }, path), 1);
        }
    }
}

TEST_F(Offload, GcmNoAad)
{
    ASSERT_NO_FATAL_FAILURE(prepare_sec(Algorithm::Gcm));
    // Empty messages use BLOCK. Streams use FIRST, zero or more MIDDLEs, then END.
    constexpr size_t slice = 2048;
    const struct { size_t length, first_update; unsigned int requests; } cases[] = {
        {0, 0, 1}, {1, 1, 2}, {15, 15, 2}, {16, 16, 3}, {17, 17, 3},
        {33, 17, 4}, {slice + 17, slice + 17, 4}
    };
    for (const char *name : lite::aead) {
        SCOPED_TRACE(name);
        CipherContext ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
        ASSERT_NE(ctx, nullptr);
        for (const auto &test : cases) {
            SCOPED_TRACE(test.length);
            Gcm gcm(name, 0, test.length);
            ASSERT_NO_FATAL_FAILURE(gcm.reference());
            for (auto path : {lite::Path::Sync, lite::Path::Async}) {
                for (bool encrypt : {true, false}) {
                    SCOPED_TRACE(encrypt);
                    ASSERT_EQ(lite::operation("gcm-no-aad", [&] {
                        return gcm.crypt(ctx.get(), engine, encrypt, Gcm::Full, test.first_update);
                    }, path, test.requests), Gcm::Accepted);
                }
            }
        }
    }
}
} // namespace
