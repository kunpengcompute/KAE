#include "testsuit_common.h"

#include <algorithm>
#include <chrono>
#include <future>
#include <poll.h>
#include <thread>
#include <set>

#ifdef KAE_920LITE
namespace lite {
int sec_threads = 1;

std::string parameter_name(const ::testing::TestParamInfo<const char *> &info)
{
    std::string name(info.param);
    std::replace(name.begin(), name.end(), '-', '_');
    return name;
}

static bool check_nids(const char *group, int count, const int *actual, const std::set<int> &expected)
{
    if (actual && count == static_cast<int>(expected.size()) &&
        std::set<int>(actual, actual + count) == expected)
        return true;
    fprintf(stderr, "Unexpected %s registration (expected %zu, found %d)\n", group, expected.size(), count);
    return false;
}

bool check_registration(ENGINE *e)
{
    const auto get_ciphers = ENGINE_get_ciphers(e);
    const auto get_digests = ENGINE_get_digests(e);
    const auto get_pkeys = ENGINE_get_pkey_meths(e);
    if (!get_ciphers || !get_digests || !get_pkeys || !ENGINE_get_RSA(e) || ENGINE_get_DH(e))
        return false;

    std::set<int> cipher_ids;
    auto add_cipher = [&](const char *name) {
        const auto *cipher = EVP_get_cipherbyname(name);
        const auto *method = cipher ? ENGINE_get_cipher(e, EVP_CIPHER_nid(cipher)) : nullptr;
        if (!method || EVP_CIPHER_nid(method) != EVP_CIPHER_nid(cipher)) {
            fprintf(stderr, "Missing or mismatched cipher %s\n", name);
            return false;
        }
        return cipher_ids.insert(EVP_CIPHER_nid(cipher)).second;
    };
    for (const char *name : ciphers)
        if (!add_cipher(name)) return false;
    for (const char *name : aead)
        if (!add_cipher(name)) return false;

    const int *ids = nullptr;
    int count = get_ciphers(e, nullptr, &ids, 0);
    if (!check_nids("cipher", count, ids, cipher_ids)) return false;
    count = get_digests(e, nullptr, &ids, 0);
    std::set<int> digest_ids;
    for (const char *name : digests) {
        const auto *md = EVP_get_digestbyname(name);
        const auto *method = md ? ENGINE_get_digest(e, EVP_MD_type(md)) : nullptr;
        if (!method || EVP_MD_type(method) != EVP_MD_type(md)) {
            fprintf(stderr, "Missing or mismatched digest %s\n", name);
            return false;
        }
        digest_ids.insert(EVP_MD_type(md));
    }
    if (!check_nids("digest", count, ids, digest_ids)) return false;
    const std::set<int> pkeys = {EVP_PKEY_RSA, EVP_PKEY_SM2, EVP_PKEY_HMAC, EVP_PKEY_EC};
    count = get_pkeys(e, nullptr, &ids, 0);
    if (!check_nids("pkey", count, ids, pkeys)) return false;
    for (int nid : pkeys)
        if (!ENGINE_get_pkey_meth(e, nid)) return false;
    return true;
}

#ifdef KAE_TEST_HARDWARE
extern "C" void kae_probe_begin(const char *family);
extern "C" int kae_probe_end(int hardware, int asynchronous, unsigned int expected_requests);
bool hardware_mode() { return true; }
#else
bool hardware_mode() { return false; }
#endif

int operation(const char *family, const std::function<int()> &task, Path path, unsigned int expected_requests)
{
#ifdef KAE_TEST_HARDWARE
    kae_probe_begin(family);
#else
    (void)family;
    (void)expected_requests;
#endif
    int result = path == Path::Sync ? task() : run_async_job(task);
#ifdef KAE_TEST_HARDWARE
    if (!kae_probe_end(path != Path::Software, path == Path::Async, expected_requests))
        return 0;
#endif
    return result;
}
} // namespace lite
#endif

std::string algorithm_case_name(const testing::TestParamInfo<AlgorithmParam> &info)
{
#ifdef KAE_920LITE
    return lite::parameter_name({info.param.name, info.index}) + "_" + std::to_string(info.param.length);
#else
    // Existing Kunpeng scripts select cases by their original numeric suffix.
    return std::to_string(info.index);
#endif
}

void init_openssl()
{
    SSL_load_error_strings();
    ERR_load_BIO_strings();
    OpenSSL_add_all_algorithms();
}

void operate_config(std::string operate)
{
    const char *configfile = "/var/log/kae.cnf";
    const char *logfile = "/var/log/kae.log";
    if (operate == "create"){
        if (access(configfile,0) != 0){
            FILE *fp = fopen(configfile, "w+");
            fprintf(fp, "[LogSection]\n");
            fprintf(fp,"debug_level=debug\n");
            fclose(fp);
        }
        if (access(logfile,0) == 0){
            FILE *fp = fopen(logfile,"w");
            fclose(fp);
        }
    }else if (operate == "remove"){
        if (access(configfile,0) == 0){
            remove(configfile);
        }
        if (access(logfile,0) == 0){
            remove(logfile);
        }
    }else
        printf("No legal input method");
}

int GetExpectedResults(char *cmpstr, int size)
{
    const char *logfile = "/var/log/kae.log";
    if (access(logfile,0) != 0){
        printf("the logfile is not exist!");
        return -1;
    }
    FILE *fp = fopen(logfile,"rb");

    int i = 0, end;
    char *part = (char *)malloc(size * sizeof(char));
    fseek(fp, 0L, SEEK_END);
    end = ftell(fp) - size + 2;

    while(i < end){
        int j = 0;
        fseek(fp, i++, SEEK_SET);
        fgets(part, size, fp);
        while(*part){
            if(*cmpstr == *part){
                j++;
                cmpstr++;
                part++;
                continue;
            }
            break;
        }
        if(j == size - 1)
            return 0;
        else {
            cmpstr -= j;
            part -= j;
        }
    }
    fclose(fp);
    free(part);
    return -1;
}

// OpenSSL copies its argument block. Keep the callable and its output buffers
// in the caller and copy only a pointer to the callable into the job.
int run_async_job(const std::function<int()> &task)
{
    std::unique_ptr<ASYNC_WAIT_CTX, decltype(&ASYNC_WAIT_CTX_free)>
        wait(ASYNC_WAIT_CTX_new(), ASYNC_WAIT_CTX_free);
    if (!wait)
        return 0;

    auto invoke = [](void *arg) {
        const auto *callback = *static_cast<const std::function<int()> **>(arg);
        return (*callback)();
    };
    const auto *arg = &task;
    ASYNC_JOB *job = nullptr;
    int result = 0;
    using namespace std::chrono;
    const auto deadline = steady_clock::now() + seconds(30);
    for (;;) {
        int status = ASYNC_start_job(&job, wait.get(), &result, invoke, &arg, sizeof(arg));
        if (status == ASYNC_FINISH)
            return result;
        if (status != ASYNC_PAUSE) {
            fprintf(stderr, "ASYNC_start_job failed (status %d)\n", status);
            return 0;
        }

        size_t count = 0;
        OSSL_ASYNC_FD fd = OSSL_BAD_ASYNC_FD;
        if (!ASYNC_WAIT_CTX_get_all_fds(wait.get(), nullptr, &count) || count > 1)
            break;
        if (count == 0) {
            // A job can also yield without registering an event.
            if (steady_clock::now() >= deadline)
                break;
            std::this_thread::yield();
            continue;
        }
        if (!ASYNC_WAIT_CTX_get_all_fds(wait.get(), &fd, &count) || count != 1 || fd < 0)
            break;
        pollfd event = {fd, POLLIN, 0};
        int ready;
        do {
            auto remaining = duration_cast<milliseconds>(deadline - steady_clock::now()).count();
            ready = remaining > 0 ? poll(&event, 1, remaining) : 0;
        } while (ready < 0 && errno == EINTR);
        if (ready != 1 || !(event.revents & POLLIN))
            break;
    }
    // OpenSSL 1.1.1 has no cancel for paused jobs. Their DMA buffers may
    // still be in use, so do not unwind the test and free the buffers.
    fprintf(stderr, "Timed out or failed waiting for a paused KAE job\n");
    _exit(EXIT_FAILURE);
}

void run_in_threads(int count, const std::function<void(int)> &check)
{
    std::vector<std::future<void>> workers;
    for (int i = 0; i < count; ++i)
        workers.emplace_back(std::async(std::launch::async, check, i));
    for (auto &worker : workers)
        worker.get();
}

void run_fork_test(const std::function<void()> &check)
{
    pid_t pid = fork();
    ASSERT_GE(pid, 0);
    check();
    if (pid == 0)
        _exit(::testing::Test::HasFailure() ? EXIT_FAILURE : EXIT_SUCCESS);

    int status;
    pid_t child;
    do {
        child = waitpid(pid, &status, 0);
    } while (child < 0 && errno == EINTR);
    ASSERT_EQ(child, pid);
    ASSERT_TRUE(WIFEXITED(status)) << "Child status " << status;
    EXPECT_EQ(WEXITSTATUS(status), EXIT_SUCCESS) << "Child check failed";
}

int digest_message(ENGINE *engine, const EVP_MD *md, const Bytes &input,
                   int chunk, Bytes &output)
{
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    output.clear();
    if (!md || !ctx || chunk <= 0 || !EVP_DigestInit_ex(ctx.get(), md, engine))
        return 0;
    for (size_t pos = 0; pos < input.size(); pos += chunk) {
        size_t n = std::min<size_t>(chunk, input.size() - pos);
        if (!EVP_DigestUpdate(ctx.get(), input.data() + pos, n))
            return 0;
    }
    unsigned int len = 0;
    output.resize(EVP_MAX_MD_SIZE);
    if (!EVP_DigestFinal_ex(ctx.get(), output.data(), &len) || !len ||
        len != static_cast<unsigned int>(EVP_MD_size(md)))
        return 0;
    output.resize(len);
    return 1;
}

int sec2_loop_digest(ENGINE *e, const EVP_MD *md, int buf_len, int update_cnt)
{
    Bytes input(buf_len * update_cnt), reference, output;
    if (!e || RAND_bytes(input.data(), input.size()) != 1 ||
        !digest_message(nullptr, md, input, input.size(), reference) ||
        !digest_message(e, md, input, buf_len, output))
        return -1;
    return reference == output ? 0 : -1;
}

int CipherData::transform(ENGINE *engine, bool encrypt, const Bytes &input, Bytes &output,
                          int chunk, bool padding) const
{
    std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>
        ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    output.clear();
    if (!cipher || !ctx || chunk <= 0 ||
        !EVP_CipherInit_ex(ctx.get(), cipher, engine, key, iv, encrypt) ||
        !EVP_CIPHER_CTX_set_padding(ctx.get(), padding))
        return 0;

    // EVP can buffer partial blocks. Track consumed input and produced output
    // separately for each operation, including concurrent and forked tests.
    output.resize(input.size() + EVP_MAX_BLOCK_LENGTH);
    int written = 0, len = 0;
    for (size_t pos = 0; pos < input.size(); pos += chunk) {
        int n = std::min<size_t>(chunk, input.size() - pos);
        if (!EVP_CipherUpdate(ctx.get(), output.data() + written, &len, input.data() + pos, n))
            return 0;
        written += len;
    }
    if (!EVP_CipherFinal_ex(ctx.get(), output.data() + written, &len))
        return 0;
    output.resize(written + len);
    return 1;
}

int sec_loop_cipher(ENGINE *e, const EVP_CIPHER *cipher, int buf_len, int update_cnt, int fillmode)
{
    CipherData data{cipher};
    Bytes input(buf_len * update_cnt), encrypted, output;
    if (!e || !data.randomize(input) ||
        !data.transform(e, true, input, encrypted, buf_len, fillmode) ||
        !data.transform(e, false, encrypted, output, buf_len, fillmode))
        return -1;
    return input == output ? 0 : -1;
}

int evp_encrypt(EVP_PKEY *key, unsigned char *encData, size_t *enclen, unsigned char *srcStr, ENGINE *eng)
{
    int ret;
    EVP_PKEY_CTX *ectx;
    ectx = EVP_PKEY_CTX_new(key, eng);
    if (!ectx || EVP_PKEY_encrypt_init(ectx) <= 0) {
        EVP_PKEY_CTX_free(ectx);
        return 0;
    }

    ret = EVP_PKEY_encrypt(ectx, encData, enclen, srcStr, strlen((const char *)srcStr));
    EVP_PKEY_CTX_free(ectx);
    if (ret < 0) {
        unsigned long ulErr = ERR_get_error();  
        char szErrMsg[1024] = { 0 };
        ERR_error_string(ulErr, szErrMsg);  
        printf("public key encrypt error:%s\n", szErrMsg);
    }
    return ret;
}

int evp_decrypt(EVP_PKEY *key, unsigned char *decData, size_t *declen, unsigned char *encData, size_t enclen, ENGINE *eng)
{
    int ret;
    EVP_PKEY_CTX *dctx;
    dctx = EVP_PKEY_CTX_new(key, eng);
    if (!dctx || EVP_PKEY_decrypt_init(dctx) <= 0) {
        EVP_PKEY_CTX_free(dctx);
        return 0;
    }

    ret = EVP_PKEY_decrypt(dctx, decData, declen, encData, enclen);
    EVP_PKEY_CTX_free(dctx);
    if (ret <= 0) 
    {
        unsigned long ulErr = ERR_get_error();  
        char szErrMsg[1024] = { 0 };
        ERR_error_string(ulErr, szErrMsg);  
        printf("private key decrtpt error:%s\n", szErrMsg);
    }
    return ret;
}

int evp_sign(EVP_PKEY *key, unsigned char *encData, size_t *enclen, unsigned char *srcStr, ENGINE *eng)
{
    int ret = 0;
    EVP_PKEY_CTX *ectx;
    ectx = EVP_PKEY_CTX_new(key, eng);
    if (!ectx || EVP_PKEY_sign_init(ectx) <= 0) {
        EVP_PKEY_CTX_free(ectx);
        return 0;
    }
    if (EVP_PKEY_sign(ectx, NULL, enclen, srcStr, strlen((const char *)srcStr)) != 1) {
        printf("Failed to get signature length.\n");
        EVP_PKEY_CTX_free(ectx);
        return ret;
    }
    ret = EVP_PKEY_sign(ectx, encData, enclen, srcStr, strlen((const char *)srcStr));
    EVP_PKEY_CTX_free(ectx);
    if (ret < 0) {
        unsigned long ulErr = ERR_get_error();  
        char szErrMsg[1024] = { 0 };
        ERR_error_string(ulErr, szErrMsg);  
        printf("sign error:%s\n", szErrMsg);
    }
    return ret;
}

int evp_verify(EVP_PKEY *key, unsigned char *decData, size_t declen, unsigned char *encData, size_t enclen, ENGINE *eng)
{
    int ret = 1;
    EVP_PKEY_CTX *dctx;
    dctx = EVP_PKEY_CTX_new(key, eng);
    if (!dctx || EVP_PKEY_verify_init(dctx) <= 0) {
        EVP_PKEY_CTX_free(dctx);
        return 0;
    }
    ret = EVP_PKEY_verify(dctx, encData, enclen, decData, declen);
    EVP_PKEY_CTX_free(dctx);
    if (ret <= 0) {
        unsigned long ulErr = ERR_get_error();  
        char szErrMsg[1024] = { 0 };
        ERR_error_string(ulErr, szErrMsg); 
        printf("verify error:%s\n", szErrMsg);
    }
    return ret;
}

int generate_rsa(RSA *rsa, int bits)
{
    std::unique_ptr<BIGNUM, decltype(&BN_free)> exponent(BN_new(), BN_free);
    return rsa && exponent && BN_set_word(exponent.get(), RSA_F4) &&
           RSA_generate_key_ex(rsa, bits, exponent.get(), nullptr) == 1 &&
           RSA_bits(rsa) == bits && RSA_check_key_ex(rsa, nullptr) == 1;
}

int rsa_various_padding_mode(int keylen, const Bytes &input, int padding)
{
    std::unique_ptr<ENGINE, decltype(&ENGINE_free)> engine(ENGINE_by_id("kae"), ENGINE_free);
    if (!engine)
        return FALSE;
    std::unique_ptr<RSA, decltype(&RSA_free)> rsa(RSA_new_method(engine.get()), RSA_free);
    if (!generate_rsa(rsa.get(), keylen))
        return FALSE;

    int size = RSA_size(rsa.get());
    int len = input.size();
    Bytes encrypted(size), output(size);
    if (RSA_public_encrypt(len, input.data(), encrypted.data(), rsa.get(), padding) != size ||
        RSA_private_decrypt(size, encrypted.data(), output.data(), rsa.get(), padding) != len ||
        memcmp(output.data(), input.data(), len))
        return FALSE;
    if (padding == RSA_PKCS1_OAEP_PADDING)
        return TRUE;

    return RSA_private_encrypt(len, input.data(), encrypted.data(), rsa.get(), padding) == size &&
           RSA_public_decrypt(size, encrypted.data(), output.data(), rsa.get(), padding) == len &&
           !memcmp(output.data(), input.data(), len);
}

int rsa_software_and_hardware_switch_mode(int keylen)
{
    ENGINE *engine;
    OPENSSL_init_crypto(OPENSSL_INIT_LOAD_CONFIG, NULL);
    engine = ENGINE_by_id("kae");
    EVP_PKEY *pkey, *pri_key;
    int bit = keylen;
    unsigned long e = RSA_F4;  // 65537
    BIGNUM *e_value = BN_new();
    BN_set_word(e_value, e);
    RSA *rsa = RSA_new_method(NULL);
    RSA_generate_key_ex(rsa, bit, e_value, NULL);
    if(RSA_check_key_ex(rsa, NULL) <= 0) {
        printf("Failed to generate the key.\n");
        return FALSE;
    }

    pkey = EVP_PKEY_new();
    pri_key = EVP_PKEY_new();

    RSA *public_key = RSAPublicKey_dup(rsa);
    RSA *private_key = RSAPrivateKey_dup(rsa);
    EVP_PKEY_set1_RSA(pkey, public_key);
    EVP_PKEY_set1_RSA(pri_key, private_key);

    int ret;
    size_t enclen, declen, siglen;
    unsigned char *srcStr = (unsigned char *)"123456789";
    int key_len = RSA_size(rsa);
    unsigned char *encData = (unsigned char *)malloc(key_len + 1);
    memset(encData, 0, key_len + 1);
    unsigned char *decData = (unsigned char *)malloc(key_len + 1);
    memset(decData, 0, key_len + 1);

    unsigned char *signData = (unsigned char *)malloc(key_len + 1);
    memset(signData, 0, key_len + 1);

    enclen = key_len + 1;
    ret = evp_encrypt(pkey, encData, &enclen, srcStr, engine);
    if(ret <= 0) {
        printf("Encryption failed.\n");
        return FALSE;
    }
    declen = key_len + 1;
    ret = evp_decrypt(pri_key, decData, &declen, encData, enclen, engine);
    if(ret <= 0) {
        printf("Decryption failed.\n");
        return FALSE;
    }
    if(declen != strlen((const char *)srcStr) || memcmp(decData, srcStr, declen) != 0) {
        printf("Failed to encrypt or decrypt the result.\n");
        return FALSE;
    }

    ret = evp_sign(pri_key, signData, &siglen, srcStr, engine);
    if(ret <= 0) {
        printf("Failed to sign the signature.\n");
        return FALSE;
    }
    ret = evp_verify(pkey, srcStr, strlen((const char *)srcStr), signData, siglen, engine);
    if(ret != 1) {
        printf("Failed to verify the signature.\n");
        return FALSE;
    }
   
    return TRUE;

}
