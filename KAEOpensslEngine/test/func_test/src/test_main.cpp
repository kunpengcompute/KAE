// SPDX-License-Identifier: Apache-2.0
#include "testsuit_common.h"

namespace {
#ifdef KAE_920LITE
constexpr const char *platform = "920lite";
#else
constexpr const char *platform = "kunpeng";
#endif

// Accept both --name value and --name=value. An empty value is invalid.
const char *option_value(char **argv, int &index, const char *name)
{
    const char *arg = argv[index];
    const size_t len = strlen(name);
    if (!strcmp(arg, name))
        return argv[index + 1] ? argv[++index] : "";
    return !strncmp(arg, name, len) && arg[len] == '=' ? arg + len + 1 : nullptr;
}

bool matches_platform(ENGINE *engine)
{
#ifdef KAE_920LITE
    // Offload.Ecdsa reports a missing hardware EC method in its own test result.
    return lite::check_registration(engine);
#else
    // Both builds use the ID "kae". SM4-GCM gets its NID during engine binding.
    const int sm4_gcm = OBJ_sn2nid("SM4-GCM");
    const bool lite = sm4_gcm != NID_undef && !ENGINE_get_DH(engine) &&
                      ENGINE_get_cipher(engine, sm4_gcm) &&
                      ENGINE_get_pkey_meth(engine, EVP_PKEY_HMAC);
    return !lite;
#endif
}
} // namespace

int main(int argc, char **argv)
{
    const char *requested = nullptr;
#ifdef KAE_920LITE
    bool sec_threads_seen = false;
#endif
    int count = 1;
    for (int i = 1; i < argc; ++i) {
        if (const char *value = option_value(argv, i, "--platform")) {
            if (requested || !*value) {
                fprintf(stderr, "Expected one --platform kunpeng|920lite\n");
                return 2;
            }
            requested = value;
#ifdef KAE_920LITE
        } else if (const char *value = option_value(argv, i, "--sec-threads")) {
            if (lite::hardware_mode()) {
                fprintf(stderr, "--sec-threads applies only to kaetest SEC stress tests.\n");
                return 2;
            }
            if (sec_threads_seen || (strcmp(value, "1") && strcmp(value, "10"))) {
                fprintf(stderr, "Specify --sec-threads 1 or 10 at most once.\n");
                return 2;
            }
            lite::sec_threads = atoi(value);
            sec_threads_seen = true;
#endif
        } else {
            argv[count++] = argv[i];
        }
    }
    argv[count] = nullptr;
    ::testing::InitGoogleTest(&count, argv);
    if (count == 2 && (!strcmp(argv[1], "--help") || !strcmp(argv[1], "-h"))) {
        printf("Built for %s. Usage: %s --platform %s [GoogleTest options]\n",
               platform, argv[0], platform);
#ifdef KAE_920LITE
        if (!lite::hardware_mode())
            printf("  --sec-threads 1|10   SEC stress and queue tests (default 1).\n");
#endif
        return 0;
    }
    if (count != 1) {
        fprintf(stderr, "Unknown argument: %s\n", argv[1]);
        return 2;
    }
    // Keep running existing Kunpeng scripts without a platform argument.
    bool list = ::testing::GTEST_FLAG(list_tests);
#ifdef KAE_920LITE
    if (lite::hardware_mode()) {
        if (::testing::GTEST_FLAG(filter) != "*" || ::testing::GTEST_FLAG(repeat) != 1) {
            fprintf(stderr, "Run kaetest_hw once without filters to check all hardware paths.\n");
            return 2;
        }
        ::testing::GTEST_FLAG(filter) = "Offload.*";
    }
#endif
    if ((!list || requested) && strcmp(requested ? requested : "kunpeng", platform)) {
        fprintf(stderr, "This kaetest was built for %s. Run with --platform %s.\n", platform, platform);
        return 2;
    }

    ENGINE *engine = nullptr;
    if (!list) {
#ifdef KAE_920LITE
        if (!lite::hardware_mode())
            printf("SEC stress tests use %d thread(s).\n", lite::sec_threads);
#endif
        init_openssl();
        ENGINE_load_dynamic();
        engine = ENGINE_by_id("kae");
        if (!engine || !ENGINE_init(engine)) {
            fprintf(stderr, "Cannot initialize kae for %s. Check OPENSSL_ENGINES.\n", platform);
            ERR_print_errors_fp(stderr);
            ENGINE_free(engine);
            return 1;
        }
        if (!matches_platform(engine)) {
            fprintf(stderr, "Loaded kae does not match %s. Check OPENSSL_ENGINES.\n", platform);
            ENGINE_finish(engine);
            ENGINE_free(engine);
            return 1;
        }
    }

    int result = RUN_ALL_TESTS();
    if (engine) {
        ENGINE_finish(engine);
        ENGINE_free(engine);
    }
    if (!::testing::UnitTest::GetInstance()->test_to_run_count()) {
        fprintf(stderr, "No tests selected for %s.\n", platform);
        return 2;
    }
    return result;
}
