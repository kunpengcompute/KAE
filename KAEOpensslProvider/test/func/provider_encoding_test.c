/*
 * Copyright 2026 Huawei Technologies Co., Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/buffer.h>
#include <openssl/err.h>
#include <openssl/x509.h>
#include "prov.h"
#include "prov_bio.h"
#include "prov_packet.h"
#include "prov_der_writer.h"

#define CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "Encoding test line %d failed: %s\n", __LINE__, #condition); \
        ERR_print_errors_fp(stderr); \
        exit(1); \
    } \
} while (0)

static void test_forward_packets(void)
{
    const unsigned char expected[] = {
        0, 12, 0x7a, 4, 0xaa, 0xaa, 0x12, 0x34, 2, 'x', 'y', 2, 'a', 'b'
    };
    unsigned char buffer[64], *reserved = NULL, *allocated = NULL;
    size_t length = 0;
    WPACKET packet;

    CHECK(WPACKET_init_static_len(&packet, buffer, sizeof(buffer), 2));
    CHECK(WPACKET_set_max_size(&packet, sizeof(buffer)));
    CHECK(WPACKET_put_bytes_u8(&packet, 0x7a));
    CHECK(WPACKET_start_sub_packet_len__(&packet, 1));
    CHECK(WPACKET_set_flags(&packet, WPACKET_FLAGS_NON_ZERO_LENGTH));
    CHECK(!WPACKET_close(&packet));
    CHECK(WPACKET_memset(&packet, 0xaa, 2));
    CHECK(WPACKET_put_bytes_u16(&packet, 0x1234));
    CHECK(WPACKET_get_length(&packet, &length) && length == 4);
    CHECK(WPACKET_fill_lengths(&packet) && buffer[3] == 4 && buffer[1] == 6);
    CHECK(WPACKET_close(&packet));
    CHECK(WPACKET_sub_memcpy_u8(&packet, "xy", 2));
    CHECK(WPACKET_sub_reserve_bytes__(&packet, 2, &reserved, 1));
    CHECK(WPACKET_sub_allocate_bytes_u8(&packet, 2, &allocated) && reserved == allocated);
    memcpy(allocated, "ab", 2);
    CHECK(WPACKET_start_sub_packet_len__(&packet, 1));
    CHECK(WPACKET_set_flags(&packet, WPACKET_FLAGS_ABANDON_ON_ZERO_LENGTH));
    CHECK(!WPACKET_fill_lengths(&packet));
    CHECK(WPACKET_close(&packet));
    CHECK(!WPACKET_set_max_size(&packet, 2));
    CHECK(!WPACKET_reserve_bytes(&packet, sizeof(buffer), NULL));
    CHECK(WPACKET_finish(&packet));
    CHECK(WPACKET_get_total_written(&packet, &length) && length == sizeof(expected));
    CHECK(memcmp(buffer, expected, sizeof(expected)) == 0);
    WPACKET_cleanup(&packet);
}

static void test_dynamic_and_sizing_packets(void)
{
    unsigned char body[512];
    BUF_MEM *buffer = BUF_MEM_new();
    WPACKET packet;
    size_t length;

    CHECK(buffer != NULL && WPACKET_init(&packet, buffer));
    memset(body, 0x67, sizeof(body));
    CHECK(WPACKET_memcpy(&packet, body, sizeof(body)));
    CHECK(WPACKET_finish(&packet));
    CHECK(WPACKET_get_total_written(&packet, &length) && length == sizeof(body));
    CHECK(memcmp(body, buffer->data, length) == 0);
    WPACKET_cleanup(&packet);
    BUF_MEM_free(buffer);

    CHECK(WPACKET_init_null(&packet, 2));
    CHECK(WPACKET_is_null_buf(&packet));
    CHECK(WPACKET_put_bytes_u32(&packet, 0x12abcdef));
    CHECK(WPACKET_memset(&packet, 0, 3));
    CHECK(WPACKET_memcpy(&packet, NULL, 0));
    CHECK(WPACKET_finish(&packet));
    CHECK(WPACKET_get_total_written(&packet, &length) && length == 7);
    WPACKET_cleanup(&packet);

    CHECK(WPACKET_init_null_der(&packet));
    CHECK(ossl_DER_w_begin_sequence(&packet, -1));
    CHECK(ossl_DER_w_octet_string(&packet, -1, body, sizeof(body)));
    CHECK(ossl_DER_w_end_sequence(&packet, -1) && WPACKET_finish(&packet));
    CHECK(WPACKET_get_total_written(&packet, &length) && length == sizeof(body) + 8);
    WPACKET_cleanup(&packet);
}

static void test_der_values(void)
{
    const unsigned char octets[] = { 0x01, 0xab, 0x00 };
    const unsigned char expected[] = {
        0x30, 0x10, 0x02, 2, 0, 0x80,
        0x02, 3, 1, 0, 1, 0x04, 3, 1, 0xab, 0, 0x05, 0
    };
    unsigned char buffer[64];
    BIGNUM *wide = BN_new();
    WPACKET packet;
    size_t length;

    CHECK(wide != NULL && BN_set_word(wide, 65537));
    CHECK(WPACKET_init_der(&packet, buffer, sizeof(buffer)));
    CHECK(ossl_DER_w_begin_sequence(&packet, -1));
    CHECK(ossl_DER_w_null(&packet, -1));
    CHECK(ossl_DER_w_octet_string(&packet, -1, octets, sizeof(octets)));
    CHECK(ossl_DER_w_bn(&packet, -1, wide));
    CHECK(ossl_DER_w_uint32(&packet, -1, 128));
    CHECK(ossl_DER_w_end_sequence(&packet, -1) && WPACKET_finish(&packet));
    CHECK(WPACKET_get_total_written(&packet, &length) && length == sizeof(expected));
    CHECK(memcmp(WPACKET_get_curr(&packet), expected, length) == 0);
    WPACKET_cleanup(&packet);

    CHECK(WPACKET_init_der(&packet, buffer, sizeof(buffer)));
    CHECK(ossl_DER_w_octet_string_uint32(&packet, 2, 0x12345678));
    CHECK(ossl_DER_w_uint32(&packet, -1, 0));
    CHECK(WPACKET_finish(&packet));
    CHECK(WPACKET_get_curr(&packet)[0] == 0x02 && WPACKET_get_curr(&packet)[2] == 0);
    WPACKET_cleanup(&packet);
    BN_free(wide);
}

static void test_signature_identifiers(void)
{
    const struct {
        int digest;
        int signature;
    } algorithms[] = {
        { NID_sha1, NID_ecdsa_with_SHA1 }, { NID_sha224, NID_ecdsa_with_SHA224 },
        { NID_sha256, NID_ecdsa_with_SHA256 }, { NID_sha384, NID_ecdsa_with_SHA384 },
        { NID_sha512, NID_ecdsa_with_SHA512 }, { NID_sha3_224, NID_ecdsa_with_SHA3_224 },
        { NID_sha3_256, NID_ecdsa_with_SHA3_256 }, { NID_sha3_384, NID_ecdsa_with_SHA3_384 },
        { NID_sha3_512, NID_ecdsa_with_SHA3_512 }
    };
    unsigned char buffer[64];
    WPACKET packet;

    for (size_t i = 0; i < sizeof(algorithms) / sizeof(algorithms[0]); i++) {
        const unsigned char *in;
        const ASN1_OBJECT *oid;
        X509_ALGOR *algorithm;
        size_t length;
        CHECK(WPACKET_init_der(&packet, buffer, sizeof(buffer)));
        CHECK(ossl_DER_w_algorithmIdentifier_ECDSA_with_MD(&packet, -1, NULL, algorithms[i].digest));
        CHECK(WPACKET_finish(&packet) && WPACKET_get_total_written(&packet, &length));
        in = WPACKET_get_curr(&packet);
        algorithm = d2i_X509_ALGOR(NULL, &in, (long)length);
        CHECK(algorithm != NULL && in == buffer + sizeof(buffer));
        X509_ALGOR_get0(&oid, NULL, NULL, algorithm);
        CHECK(OBJ_obj2nid(oid) == algorithms[i].signature);
        X509_ALGOR_free(algorithm);
        WPACKET_cleanup(&packet);
    }
    CHECK(WPACKET_init_der(&packet, buffer, sizeof(buffer)));
    CHECK(!ossl_DER_w_algorithmIdentifier_ECDSA_with_MD(&packet, -1, NULL, NID_undef));
    CHECK(!ossl_DER_w_algorithmIdentifier_SM2_with_MD(&packet, -1, NULL, NID_sha256));
    WPACKET_cleanup(&packet);
}

static OSSL_CORE_BIO *core_open(const char *path, const char *mode)
{
    return (OSSL_CORE_BIO *)BIO_new_file(path, mode);
}

static OSSL_CORE_BIO *core_memory(const void *data, int len)
{
    return (OSSL_CORE_BIO *)BIO_new_mem_buf(data, len);
}

static int core_read(OSSL_CORE_BIO *bio, void *data, size_t len, size_t *read)
{
    return BIO_read_ex((BIO *)bio, data, len, read);
}

static int core_write(OSSL_CORE_BIO *bio, const void *data, size_t len, size_t *written)
{
    return BIO_write_ex((BIO *)bio, data, len, written);
}

static int core_gets(OSSL_CORE_BIO *bio, char *data, int len) { return BIO_gets((BIO *)bio, data, len); }
static int core_puts(OSSL_CORE_BIO *bio, const char *data) { return BIO_puts((BIO *)bio, data); }
static int core_ref(OSSL_CORE_BIO *bio) { return BIO_up_ref((BIO *)bio); }
static int core_free(OSSL_CORE_BIO *bio) { return BIO_free((BIO *)bio); }

static int core_ctrl(OSSL_CORE_BIO *bio, int command, long number, void *value)
{
    return (int)BIO_ctrl((BIO *)bio, command, number, value);
}

static int core_printf(OSSL_CORE_BIO *bio, const char *format, va_list args)
{
    return BIO_vprintf((BIO *)bio, format, args);
}

static void test_core_bio(void)
{
    static const char message[] = "core BIO\n";
    static const OSSL_DISPATCH core[] = {
        { OSSL_FUNC_BIO_NEW_FILE, (void (*)(void))core_open },
        { OSSL_FUNC_BIO_NEW_MEMBUF, (void (*)(void))core_memory },
        { OSSL_FUNC_BIO_READ_EX, (void (*)(void))core_read },
        { OSSL_FUNC_BIO_WRITE_EX, (void (*)(void))core_write },
        { OSSL_FUNC_BIO_GETS, (void (*)(void))core_gets },
        { OSSL_FUNC_BIO_PUTS, (void (*)(void))core_puts },
        { OSSL_FUNC_BIO_CTRL, (void (*)(void))core_ctrl },
        { OSSL_FUNC_BIO_UP_REF, (void (*)(void))core_ref },
        { OSSL_FUNC_BIO_FREE, (void (*)(void))core_free },
        { OSSL_FUNC_BIO_VPRINTF, (void (*)(void))core_printf },
        { 0, NULL }
    };
    KAE_PROV_CTX provider = { 0 };
    BIO *memory = BIO_new(BIO_s_mem());
    BIO *wrapper;
    OSSL_CORE_BIO *read_only, *file;
    char buffer[32];
    size_t len;

    CHECK(memory != NULL && ossl_bio_new_from_core_bio(&provider, (OSSL_CORE_BIO *)memory) == NULL);
    CHECK(ossl_prov_bio_new_file("/dev/null", "r") == NULL);
    CHECK(ossl_prov_bio_new_membuf(message, sizeof(message) - 1) == NULL);
    ossl_prov_bio_from_dispatch(core);
    provider.corebiometh = ossl_bio_prov_init_bio_method();
    CHECK(provider.corebiometh != NULL);
    wrapper = ossl_bio_new_from_core_bio(&provider, (OSSL_CORE_BIO *)memory);
    CHECK(wrapper != NULL && BIO_puts(wrapper, message) == (int)sizeof(message) - 1);
    CHECK(BIO_write_ex(wrapper, "tail", 4, &len) && len == 4);
    CHECK(BIO_ctrl_pending(wrapper) == sizeof(message) + 3);
    CHECK(BIO_gets(wrapper, buffer, sizeof(buffer)) == (int)sizeof(message) - 1);
    CHECK(strcmp(buffer, message) == 0);
    CHECK(BIO_read_ex(wrapper, buffer, sizeof(buffer), &len) && len == 4);
    CHECK(memcmp(buffer, "tail", 4) == 0);
    CHECK(ossl_prov_bio_printf((OSSL_CORE_BIO *)memory, "%s %d", "BIO", 3) == 5);
    BIO_free(wrapper);
    BIO_free(memory);
    read_only = ossl_prov_bio_new_membuf(message, sizeof(message) - 1);
    file = ossl_prov_bio_new_file("/dev/null", "r");
    CHECK(read_only != NULL && file != NULL);
    CHECK(ossl_prov_bio_free(read_only) && ossl_prov_bio_free(file));
    BIO_meth_free(provider.corebiometh);
}

int main(void)
{
    test_forward_packets();
    test_dynamic_and_sizing_packets();
    test_der_values();
    test_signature_identifiers();
    test_core_bio();
    puts("PASS Provider packet, DER and BIO helpers");
    return 0;
}
