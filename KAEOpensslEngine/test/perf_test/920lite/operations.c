/* SPDX-License-Identifier: Apache-2.0 */
#include <openssl/hmac.h>
#include <openssl/modes.h>
#include <openssl/rand.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "perf.h"

/* Each worker owns its keys, EVP contexts and buffers. The last ciphertext
 * and signature become the inputs of the following, separately timed phase. */
static const unsigned char message[64] = {1, 2, 3, 4};

struct rsa_test {
    ENGINE *engine;
    RSA *key;
    BIGNUM *exponent;
    int bits;
    unsigned char output[512], plain[512];
    unsigned int siglen;
};

static int rsa_op(void *ctx, enum operation op)
{
    struct rsa_test *r = ctx;

    switch (op) {
        case KEYGEN:
            RSA_free(r->key);
            r->key = RSA_new_method(r->engine);
            return r->key && RSA_generate_key_ex(r->key, r->bits, r->exponent, NULL) == 1;
        case ENCRYPT:
            return RSA_public_encrypt(32, message, r->output, r->key, RSA_PKCS1_PADDING) == r->bits / 8;
        case DECRYPT:
            return RSA_private_decrypt(r->bits / 8, r->output, r->plain, r->key, RSA_PKCS1_PADDING) == 32;
        case SIGN:
            return RSA_sign(NID_sha256, message, 32, r->output, &r->siglen, r->key) == 1;
        case VERIFY:
            return RSA_verify(NID_sha256, message, 32, r->output, r->siglen, r->key) == 1;
        default:
            return 0;
    }
}

static int bench_rsa(struct worker *w, ENGINE *engine, int bits)
{
    struct rsa_test r = {.engine = engine, .bits = bits, .exponent = BN_new()};
    int ok = r.exponent && BN_set_word(r.exponent, RSA_F4) && measure(w, RSA_OP, KEYGEN, 0, rsa_op, &r) &&
             measure(w, RSA_OP, ENCRYPT, 32, rsa_op, &r) && measure(w, RSA_OP, DECRYPT, 32, rsa_op, &r) &&
             !memcmp(r.plain, message, 32) && measure(w, RSA_OP, SIGN, 32, rsa_op, &r) &&
             measure(w, RSA_OP, VERIFY, 32, rsa_op, &r);

    RSA_free(r.key);
    BN_free(r.exponent);
    return ok;
}

struct ec_test {
    EVP_PKEY_CTX *ctx;
    unsigned char output[256], plain[64];
    size_t len;
    int bytes;
};

static int ec_op(void *ctx, enum operation op)
{
    struct ec_test *ec = ctx;
    size_t size = sizeof(ec->plain);

    switch (op) {
        case ENCRYPT:
            ec->len = sizeof(ec->output);
            return EVP_PKEY_encrypt(ec->ctx, ec->output, &ec->len, message, ec->bytes) > 0;
        case DECRYPT:
            return EVP_PKEY_decrypt(ec->ctx, ec->plain, &size, ec->output, ec->len) > 0 && size == (size_t)ec->bytes;
        case SIGN:
            ec->len = sizeof(ec->output);
            return EVP_PKEY_sign(ec->ctx, ec->output, &ec->len, message, ec->bytes) > 0;
        case VERIFY:
            return EVP_PKEY_verify(ec->ctx, ec->output, ec->len, message, ec->bytes) == 1;
        default:
            return 0;
    }
}

static int bench_ec(struct worker *w, ENGINE *engine, int curve, const EVP_MD *md)
{
    enum family family = curve == NID_sm2 ? SM2_OP : ECDSA_OP;
    struct ec_test ec = {.bytes = EVP_MD_size(md)};
    EC_KEY *key = EC_KEY_new_by_curve_name(curve);
    EVP_PKEY *pkey = EVP_PKEY_new();
    int ok = 0;

    if (!key || !pkey || !EC_KEY_generate_key(key))
        goto out;
    if (engine && family == ECDSA_OP && (!ENGINE_get_EC(engine) || !EC_KEY_set_method(key, ENGINE_get_EC(engine))))
        goto out;
    if (!EVP_PKEY_set1_EC_KEY(pkey, key) || (family == SM2_OP && !EVP_PKEY_set_alias_type(pkey, EVP_PKEY_SM2)))
        goto out;
    ec.ctx = EVP_PKEY_CTX_new(pkey, engine);
    if (!ec.ctx)
        goto out;
    if (family == SM2_OP) {
        if (EVP_PKEY_encrypt_init(ec.ctx) <= 0 || !measure(w, family, ENCRYPT, ec.bytes, ec_op, &ec))
            goto out;
        if (EVP_PKEY_decrypt_init(ec.ctx) <= 0 || !measure(w, family, DECRYPT, ec.bytes, ec_op, &ec) ||
            memcmp(ec.plain, message, ec.bytes))
            goto out;
    }
    ok = EVP_PKEY_sign_init(ec.ctx) > 0 && EVP_PKEY_CTX_set_signature_md(ec.ctx, md) > 0 &&
         measure(w, family, SIGN, ec.bytes, ec_op, &ec) && EVP_PKEY_verify_init(ec.ctx) > 0 &&
         EVP_PKEY_CTX_set_signature_md(ec.ctx, md) > 0 && measure(w, family, VERIFY, ec.bytes, ec_op, &ec);
out:
    EVP_PKEY_CTX_free(ec.ctx);
    EVP_PKEY_free(pkey);
    EC_KEY_free(key);
    return ok;
}

struct cipher_test {
    ENGINE *engine;
    EVP_CIPHER_CTX *ctx;
    const EVP_CIPHER *cipher;
    unsigned char key[32], iv[16], tag[16];
    unsigned char *input, *encrypted, *plain;
    int bytes, gcm, block_error;
    uint64_t sequence;
};

/* OpenSSL 1.1.1 has no built-in SM4-GCM. Use the same generic GCM and
 * software SM4 block primitive as the 920Lite engine's reference test. */
static void sm4_block(const unsigned char *in, unsigned char *out, const void *key)
{
    struct cipher_test *c = (struct cipher_test *)key;
    int n;

    if (!EVP_EncryptUpdate(c->ctx, out, &n, in, 16) || n != 16)
        c->block_error = 1;
}

static int software_sm4_gcm(struct cipher_test *c, int enc, const unsigned char *in, unsigned char *out)
{
    if (!EVP_EncryptInit_ex(c->ctx, EVP_sm4_ecb(), NULL, c->key, NULL) || !EVP_CIPHER_CTX_set_padding(c->ctx, 0))
        return 0;
    GCM128_CONTEXT *gcm = CRYPTO_gcm128_new(c, sm4_block);
    if (!gcm)
        return 0;
    CRYPTO_gcm128_setiv(gcm, c->iv, 12);
    int ok = !CRYPTO_gcm128_aad(gcm, message, 16);
    if (enc) {
        ok = ok && !CRYPTO_gcm128_encrypt(gcm, in, out, c->bytes);
        if (ok)
            CRYPTO_gcm128_tag(gcm, c->tag, sizeof(c->tag));
    } else {
        ok = ok && !CRYPTO_gcm128_decrypt(gcm, in, out, c->bytes) &&
             !CRYPTO_gcm128_finish(gcm, c->tag, sizeof(c->tag));
    }
    CRYPTO_gcm128_release(gcm);
    return ok && !c->block_error;
}

static int cipher_op(void *ctx, enum operation op)
{
    struct cipher_test *c = ctx;
    int enc = op == ENCRYPT;
    unsigned char *in = enc ? c->input : c->encrypted;
    unsigned char *out = enc ? c->encrypted : c->plain;
    int n, tail;

    if (enc) {
        c->sequence++;
        memcpy(c->iv, &c->sequence, sizeof(c->sequence));
    }
    if (!c->cipher)
        return software_sm4_gcm(c, enc, in, out);
    if (!EVP_CipherInit_ex(c->ctx, c->cipher, c->engine, c->key, c->iv, enc))
        return 0;
    if (c->gcm) {
        if (!EVP_CipherUpdate(c->ctx, NULL, &n, message, 16))
            return 0;
        if (!enc && EVP_CIPHER_CTX_ctrl(c->ctx, EVP_CTRL_GCM_SET_TAG, sizeof(c->tag), c->tag) != 1)
            return 0;
    } else if (!EVP_CIPHER_CTX_set_padding(c->ctx, 0)) {
        return 0;
    }
    if (!EVP_CipherUpdate(c->ctx, out, &n, in, c->bytes) || n != c->bytes ||
        !EVP_CipherFinal_ex(c->ctx, out + n, &tail) || tail)
        return 0;
    return !c->gcm || !enc || EVP_CIPHER_CTX_ctrl(c->ctx, EVP_CTRL_GCM_GET_TAG, sizeof(c->tag), c->tag) == 1;
}

static int bench_cipher(struct worker *w, ENGINE *engine, const char *name, unsigned char *data, int bytes)
{
    struct cipher_test c = {.engine = engine, .cipher = EVP_get_cipherbyname(name), .input = data, .bytes = bytes};
    int ok;

    if (c.cipher)
        c.gcm = EVP_CIPHER_mode(c.cipher) == EVP_CIPH_GCM_MODE;
    else if (!engine && !strcmp(name, "sm4-gcm"))
        c.gcm = 1;
    else
        return 0;
    c.ctx = EVP_CIPHER_CTX_new();
    c.encrypted = OPENSSL_malloc(bytes + EVP_MAX_BLOCK_LENGTH);
    c.plain = OPENSSL_malloc(bytes + EVP_MAX_BLOCK_LENGTH);
    ok = c.ctx && c.encrypted && c.plain && RAND_bytes(c.key, sizeof(c.key)) == 1 &&
         measure(w, c.gcm ? AEAD : CIPHER, ENCRYPT, bytes, cipher_op, &c) &&
         measure(w, c.gcm ? AEAD : CIPHER, DECRYPT, bytes, cipher_op, &c) && !memcmp(c.plain, data, bytes);
    EVP_CIPHER_CTX_free(c.ctx);
    OPENSSL_free(c.encrypted);
    OPENSSL_free(c.plain);
    return ok;
}

struct digest_test {
    ENGINE *engine;
    const EVP_MD *md;
    EVP_MD_CTX *ctx;
    EVP_PKEY *key;
    unsigned char *input;
    unsigned char result[EVP_MAX_MD_SIZE];
    int bytes;
};

static int digest_op(void *ctx, enum operation op)
{
    struct digest_test *d = ctx;
    unsigned int len;
    size_t size = sizeof(d->result);

    if (op == HASH)
        return EVP_Digest(d->input, d->bytes, d->result, &len, d->md, d->engine) && len == 32;

    /* Only one-shot HMAC-SM3 is offloaded. No later Update needs the input. */
    if (!EVP_MD_CTX_reset(d->ctx) || EVP_DigestSignInit(d->ctx, NULL, d->md, d->engine, d->key) != 1)
        return 0;
    EVP_MD_CTX_set_flags(d->ctx, EVP_MD_CTX_FLAG_FINALISE);
    return EVP_DigestSign(d->ctx, d->result, &size, d->input, d->bytes) == 1 && size == 32;
}

static int bench_digest(struct worker *w, ENGINE *engine, const char *name, unsigned char *data, int bytes)
{
    struct digest_test d = {.engine = engine, .input = data, .bytes = bytes};
    unsigned char ref[EVP_MAX_MD_SIZE];
    unsigned int len;
    int ok;

    d.md = !strcmp(name, "sha256") ? EVP_sha256() : EVP_sm3();
    if (!strcmp(name, "hmac-sm3")) {
        d.key = EVP_PKEY_new_mac_key(EVP_PKEY_HMAC, NULL, message, 32);
        d.ctx = EVP_MD_CTX_new();
        ok = d.ctx && d.key && HMAC(d.md, message, 32, data, bytes, ref, &len) &&
             measure(w, DIGEST, MAC, bytes, digest_op, &d);
        EVP_PKEY_free(d.key);
        EVP_MD_CTX_free(d.ctx);
    } else {
        ok = EVP_Digest(data, bytes, ref, &len, d.md, NULL) && measure(w, DIGEST, HASH, bytes, digest_op, &d);
    }
    return ok && len == 32 && !memcmp(d.result, ref, len);
}

int benchmark(struct worker *w, ENGINE *engine, const char *name, int bytes)
{
    unsigned char *data;
    int ok;

    if (!bytes) {
        if (!strcmp(name, "rsa-1024") || !strcmp(name, "rsa-2048") || !strcmp(name, "rsa-4096"))
            return bench_rsa(w, engine, atoi(name + 4));
        if (!strcmp(name, "sm2"))
            return bench_ec(w, engine, NID_sm2, EVP_sm3());
        if (!strcmp(name, "ecdsa-p256"))
            return bench_ec(w, engine, NID_X9_62_prime256v1, EVP_sha256());
        if (!strcmp(name, "ecdsa-p384"))
            return bench_ec(w, engine, NID_secp384r1, EVP_sha384());
        if (!strcmp(name, "ecdsa-p521"))
            return bench_ec(w, engine, NID_secp521r1, EVP_sha512());
        return 0;
    }

    data = OPENSSL_malloc(bytes);
    if (!data)
        return 0;
    memset(data, 0x5a, bytes);
    if (!strcmp(name, "sm3") || !strcmp(name, "sha256") || !strcmp(name, "hmac-sm3"))
        ok = bench_digest(w, engine, name, data, bytes);
    else
        ok = bench_cipher(w, engine, name, data, bytes);
    OPENSSL_free(data);
    return ok;
}
