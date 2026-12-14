#pragma once

#include <functional>
#include <memory>
#include <openssl/async.h>
#include <openssl/rand.h>
#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <errno.h>
#include <string.h>
#include <math.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <time.h>
#include <openssl/bio.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/engine.h>
#include <sys/types.h>
#include <sys/ipc.h>
#include <sys/sem.h>
#include <sys/wait.h>
#include <openssl/rsa.h>
#include <iostream>
#include <pthread.h>
#include <vector>


#include "openssl/evp.h"
#include "openssl/conf.h"
#include "openssl/obj_mac.h"
#include "openssl/dh.h"
#include "gtest/gtest.h"

#define PATHNAME "."
#define PROJ_ID 0x6666
#define FALSE 0
#define TRUE 1

#define SM3_SOFT_PACKAGE_SIZE   60
#define SM3_ENGINE_PACKAGE_SIZE  768

#define SM4_NOINTEGER_SMALL_PACKAGE_SIZE   201
#define SM4_INTEGER_SMALL_PACKAGE_SIZE   224
#define SM4_NOINTEGER_BIG_PACKAGE_SIZE     2070
#define SM4_INTEGER_BIG_PACKAGE_SIZE     3072

#define AES_NOINTEGER_PACKAGE_SIZE   203
#define AES_INTEGER_PACKAGE_SIZE   224

void init_openssl();
void operate_config(std::string operate);
int GetExpectedResults(char *cmpstr, int size);
using Bytes = std::vector<unsigned char>;

struct AlgorithmParam {
    const char *name;
    int length;
};

inline void PrintTo(const AlgorithmParam &param, std::ostream *out)
{
    *out << param.name << ", " << param.length << " bytes";
}

std::string algorithm_case_name(const testing::TestParamInfo<AlgorithmParam> &info);

struct CipherData {
    const EVP_CIPHER *cipher;
    unsigned char key[EVP_MAX_KEY_LENGTH];
    unsigned char iv[EVP_MAX_IV_LENGTH];

    explicit CipherData(const EVP_CIPHER *type) : cipher(type) {}

    bool randomize(Bytes &input)
    {
        return RAND_bytes(input.data(), input.size()) == 1 &&
               RAND_bytes(key, sizeof(key)) == 1 && RAND_bytes(iv, sizeof(iv)) == 1;
    }

    int transform(ENGINE *engine, bool encrypt, const Bytes &input, Bytes &output,
                  int chunk, bool padding) const;
};

int run_async_job(const std::function<int()> &task);
void run_fork_test(const std::function<void()> &check);

class EngineTest : public ::testing::Test {
protected:
    ENGINE *engine = nullptr;
    void SetUp() override
    {
        engine = ENGINE_by_id("kae");
        ASSERT_NE(engine, nullptr);
    }
    void TearDown() override
    {
        ERR_clear_error();
        ENGINE_free(engine);
    }
};

#ifdef KAE_920LITE
#include "sec_queue_reservation.h"

// Keep the independent test expectations here. The SM4-GCM NID is dynamic.
namespace lite {
constexpr const char *ciphers[] = {"sm4-cbc", "sm4-ofb", "aes-128-cbc", "aes-192-cbc",
                                    "aes-256-cbc", "aes-128-ofb", "aes-192-ofb", "aes-256-ofb"};
constexpr const char *aead[] = {"aes-128-gcm", "aes-192-gcm", "aes-256-gcm", "SM4-GCM"};
constexpr const char *digests[] = {"sm3", "sha256"};
constexpr int rsa_bits[] = {1024, 2048, 4096};
constexpr int curves[] = {NID_X9_62_prime256v1, NID_secp384r1, NID_secp521r1};
extern int sec_threads;
bool check_registration(ENGINE *engine);
bool hardware_mode();
enum class Path { Async, Sync, Software };
int operation(const char *family, const std::function<int()> &task, Path path = Path::Async,
              unsigned int expected_requests = 0);
std::string parameter_name(const ::testing::TestParamInfo<const char *> &info);
} // namespace lite

using LiteTest = EngineTest;

class QueueTest : public LiteTest {
public:
    enum class Algorithm { Rsa, Sm2, Ecdsa, Cipher, Digest, Gcm };

protected:
    static constexpr int worker_count = lite::queue_limit;
    enum class Scenario { Reuse, Release };
    void prepare_sec(Algorithm algorithm, int count = 1);
    void fork_sec(Algorithm algorithm, void (*check)());
    void run_sec_workers(Algorithm algorithm, const std::function<void(int)> &worker);
    void check_sec_queues(Algorithm algorithm, Scenario scenario, int max_threads);
    void check_queues(Algorithm algorithm, Scenario scenario, const std::function<void(int)> &worker,
                      int threads = worker_count);

    void SetUp() override;
    void TearDown() override;

private:
    void reset_sec();
    bool using_sec = false;
    void *module = nullptr;
    int (*reset_pool)() = nullptr;
    int reset_success = 0;
};

// The hardware runner executes only these representative operations.
class Offload : public QueueTest {};

template<QueueTest::Algorithm algorithm>
class SecTest : public QueueTest {
protected:
    void SetUp() override
    {
        ASSERT_NO_FATAL_FAILURE(QueueTest::SetUp());
        prepare_sec(algorithm);
    }
    void run_sec_fork(void (*check)()) { fork_sec(algorithm, check); }
    void run_parallel(const std::function<void(int)> &worker) { run_sec_workers(algorithm, worker); }
};

using CipherTest = SecTest<QueueTest::Algorithm::Cipher>;
using DigestTest = SecTest<QueueTest::Algorithm::Digest>;
using AeadTest = SecTest<QueueTest::Algorithm::Gcm>;
using MdContext = std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>;
using CipherContext = std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;
using Pkey = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
using PkeyContext = std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>;
#else
using CipherTest = EngineTest;
using DigestTest = EngineTest;
inline void run_sec_fork(void (*check)()) { run_fork_test(check); }
#endif
void run_in_threads(int count, const std::function<void(int)> &check);
int digest_message(ENGINE *engine, const EVP_MD *md, const Bytes &input, int chunk, Bytes &output);
int sec2_loop_digest(ENGINE *e, const EVP_MD *md, int buf_len, int update_cnt);
int sec_loop_cipher(ENGINE *e, const EVP_CIPHER *cipher_type, int buf_len, int update_cnt, int fillmode);

int evp_encrypt(EVP_PKEY *key, unsigned char *encData, size_t *enclen, unsigned char *srcStr, ENGINE *eng);
int evp_decrypt(EVP_PKEY *key, unsigned char *decData, size_t *declen, unsigned char *encData, size_t enclen, ENGINE *eng);

int evp_sign(EVP_PKEY *key, unsigned char *encData, size_t *enclen, unsigned char *srcStr, ENGINE *eng);
int evp_verify(EVP_PKEY *key, unsigned char *decData, size_t declen, unsigned char *encData, size_t enclen, ENGINE *eng); 

int generate_rsa(RSA *rsa, int bits);
int rsa_various_padding_mode(int keylen, const Bytes &input, int padding);
int rsa_software_and_hardware_switch_mode(int keylen);
