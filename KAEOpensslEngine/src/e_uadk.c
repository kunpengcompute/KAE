/*
 * Copyright (c) 2026 Huawei Technologies Co., Ltd.
 * Copyright 2020-2022 Linaro ltd.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <dlfcn.h>
#include <openssl/engine.h>
#ifndef KAE_920LITE
#include <uadk/wd.h>
#include "v2/async/uadk_async.h"
#endif
#include "v2/uadk.h"
#include "utils/engine_log.h"
#ifdef KAE
#include "v1/uadk_v1.h"
#endif

#define UADK_CMD_ENABLE_CIPHER_ENV	ENGINE_CMD_BASE
#define UADK_CMD_ENABLE_AEAD_ENV	(ENGINE_CMD_BASE + 1)
#define UADK_CMD_ENABLE_DIGEST_ENV	(ENGINE_CMD_BASE + 2)
#define UADK_CMD_ENABLE_RSA_ENV		(ENGINE_CMD_BASE + 3)
#define UADK_CMD_ENABLE_DH_ENV		(ENGINE_CMD_BASE + 4)
#define UADK_CMD_ENABLE_ECC_ENV		(ENGINE_CMD_BASE + 5)
#define KAE_CMD_ENABLE_ASYNC   (ENGINE_CMD_BASE + 6)
#define KAE_CMD_ENABLE_SM3   (ENGINE_CMD_BASE + 7)
#define KAE_CMD_ENABLE_SM4   (ENGINE_CMD_BASE + 8)

/* Constants used when creating the ENGINE */
const char *engine_uadk_id = "kae";
static const char *engine_uadk_name = "uadk hardware engine support";

#ifndef KAE_920LITE
static int uadk_cipher;
static int uadk_digest;
static int uadk_rsa;
static int uadk_dh;
static int uadk_ecc;
static int uadk_inited;
static pthread_mutex_t uadk_engine_mutex = PTHREAD_MUTEX_INITIALIZER;
#endif

#ifdef KAE
static int uadk_cipher_nosva;
static int uadk_digest_nosva;
static int uadk_rsa_nosva;
static int uadk_sm2_nosva;
#ifdef KAE_920LITE
static int uadk_ecdsa_nosva;
#else
static int uadk_dh_nosva;
#endif
#endif

static const ENGINE_CMD_DEFN g_uadk_cmd_defns[] = {
	{
		UADK_CMD_ENABLE_CIPHER_ENV,
		"UADK_CMD_ENABLE_CIPHER_ENV",
		"Enable or Disable cipher engine environment variable.",
		ENGINE_CMD_FLAG_NUMERIC
	},
	{
		UADK_CMD_ENABLE_AEAD_ENV,
		"UADK_CMD_ENABLE_AEAD_ENV",
		"Enable or Disable aead engine environment variable.",
		ENGINE_CMD_FLAG_NUMERIC
	},
	{
		UADK_CMD_ENABLE_DIGEST_ENV,
		"UADK_CMD_ENABLE_DIGEST_ENV",
		"Enable or Disable digest engine environment variable.",
		ENGINE_CMD_FLAG_NUMERIC
	},
	{
		UADK_CMD_ENABLE_RSA_ENV,
		"UADK_CMD_ENABLE_RSA_ENV",
		"Enable or Disable rsa engine environment variable.",
		ENGINE_CMD_FLAG_NUMERIC
	},
	{
		UADK_CMD_ENABLE_DH_ENV,
		"UADK_CMD_ENABLE_DH_ENV",
		"Enable or Disable dh engine environment variable.",
		ENGINE_CMD_FLAG_NUMERIC
	},
#ifdef KAE
    {
        KAE_CMD_ENABLE_ASYNC,
        "KAE_CMD_ENABLE_ASYNC",
        "Enable or Disable the engine async interface.",
        ENGINE_CMD_FLAG_NUMERIC
    },
    {
        KAE_CMD_ENABLE_SM3,
        "KAE_CMD_ENABLE_SM3",
        "Enable or Disable the SM3.",
        ENGINE_CMD_FLAG_NUMERIC
    },
    {
        KAE_CMD_ENABLE_SM4,
        "KAE_CMD_ENABLE_SM4",
        "Enable or Disable the SM4.",
        ENGINE_CMD_FLAG_NUMERIC
    },
#endif
	{
		UADK_CMD_ENABLE_ECC_ENV,
		"UADK_CMD_ENABLE_ECC_ENV",
		"Enable or Disable ecc engine environment variable.",
		ENGINE_CMD_FLAG_NUMERIC
	},
	{
		0, NULL, NULL, 0
	}
};

static void __attribute__((constructor)) uadk_constructor(void)
{
}

static void __attribute__((destructor)) uadk_destructor(void)
{
}

struct uadk_alg_env_enabled {
	const char *alg_name;
	__u8 env_enabled;
};

static struct uadk_alg_env_enabled uadk_env_enabled[] = {
	{ "cipher", 0 },
	{ "aead", 0 },
	{ "digest", 0 },
	{ "rsa", 0 },
	{ "dh", 0 },
	{ "ecc", 0 }
};

typedef enum kae_alg_type_enum {
	KAE_SM2_TYPE = 0,
    KAE_CIPHER_TYPE,
	KAE_DIGEST_TYPE,
	KAE_RSA_TYPE,
	KAE_DH_TYPE,
	KAE_ALG_TYPE_MAX
}kae_alg_type_e;

static const char* kae_alg_type_names[] = {
    [KAE_SM2_TYPE] = "sm2",
    [KAE_CIPHER_TYPE] = "cipher(aes/sm4)",
    [KAE_DIGEST_TYPE] = "digest",
    [KAE_RSA_TYPE] = "rsa",
    [KAE_DH_TYPE] = "dh"
};

const char* get_alg_string(kae_alg_type_e type) {
    if (type >= KAE_ALG_TYPE_MAX) {
        return "unknown kae alg type";
    }
    return kae_alg_type_names[type];
}

int uadk_e_is_env_enabled(const char *alg_name)
{
	int len = ARRAY_SIZE(uadk_env_enabled);
	int i = 0;

	while (i < len) {
		if (!strcmp(uadk_env_enabled[i].alg_name, alg_name)){
			return uadk_env_enabled[i].env_enabled;
		}
		i++;
	}
	return 0;
}

static void uadk_e_set_env_enabled(const char *alg_name, __u8 value)
{
	US_DEBUG("uadk_e_set_env_enabled satrt");
	int len = ARRAY_SIZE(uadk_env_enabled);
	int i = 0;

	while (i < len) {
		if (!strcmp(uadk_env_enabled[i].alg_name, alg_name)) {
			uadk_env_enabled[i].env_enabled = value;
			US_DEBUG("set %s env %s", alg_name, value == 0 ? "Disable" : "Enable");
			return;
		}

		i++;
	}
	US_DEBUG("%s is incorrect,Cannot set env enable or not",alg_name);
}

int uadk_e_set_env(const char *var_name, int numa_id)
{
	US_DEBUG("uadk_e_set_env start");
	char env_string[ENV_STRING_LEN] = {0};
	const char *var_s;
	int ret;

	var_s = secure_getenv(var_name);
	if (!var_s || !strlen(var_s)) {
		/* uadk will request ctxs from device on specified numa node */
		ret = snprintf(env_string, ENV_STRING_LEN, "%s%d%s%d",
			       "sync:2@", numa_id,
			       ",async:2@", numa_id);
		if (ret < 0){
			US_ERR("uadk_e_set_env failed");
			return ret;
		}
		ret = setenv(var_name, env_string, 1);
		if (ret < 0){
			US_ERR("uadk_e_set_env failed");
			return ret;
		}
	}
	US_DEBUG("uadk_e_set_env successed");
	return 0;
}

static int uadk_engine_ctrl(ENGINE *e, int cmd, long i,
			    void *p, void (*f) (void))
{
	(void)p;
	(void)f;

	if (!e) {
		fprintf(stderr, "Null Engine\n");
		return 0;
	}

	switch (cmd) {
	case UADK_CMD_ENABLE_CIPHER_ENV:
		US_DEBUG("%s cipher\n", i == 0 ? "Disable" : "Enable");
		uadk_e_set_env_enabled("cipher", i);
		break;
	case UADK_CMD_ENABLE_AEAD_ENV:
		uadk_e_set_env_enabled("aead", i);
		break;
	case UADK_CMD_ENABLE_DIGEST_ENV:
		US_DEBUG("%s digest\n", i == 0 ? "Disable" : "Enable");
		uadk_e_set_env_enabled("digest", i);
		break;
	case UADK_CMD_ENABLE_RSA_ENV:
		US_DEBUG("%s rsa\n", i == 0 ? "Disable" : "Enable");
		uadk_e_set_env_enabled("rsa", i);
		break;
	case UADK_CMD_ENABLE_DH_ENV:
		US_DEBUG("%s dh\n", i == 0 ? "Disable" : "Enable");
		uadk_e_set_env_enabled("dh", i);
		break;
	case UADK_CMD_ENABLE_ECC_ENV:
		US_DEBUG("%s ecc\n", i == 0 ? "Disable" : "Enable");
		uadk_e_set_env_enabled("ecc", i);
		break;
#ifdef KAE
    case KAE_CMD_ENABLE_ASYNC:
        US_DEBUG("%s async polling\n", i == 0 ? "Disable" : "Enable");
        if (i == 0) {
            kae_disable_async();
        } else {
            kae_enable_async();
        }
        break;
    case KAE_CMD_ENABLE_SM3:
        US_DEBUG("%s SM3\n", i == 0 ? "Disable" : "Enable");
        if (i == 0) {
            sec_digests_set_enabled(NID_sm3, 0);
        } else {
            sec_digests_set_enabled(NID_sm3, 1);
        }
        break;
    case KAE_CMD_ENABLE_SM4:
        US_DEBUG("%s SM4\n", i == 0 ? "Disable" : "Enable");
#ifdef KAE_GMSSL
        if (i == 0) {
            sec_ciphers_set_enabled(NID_sms4_ctr, 0);
            sec_ciphers_set_enabled(NID_sms4_cbc, 0);
            sec_ciphers_set_enabled(NID_sms4_ofb128, 0);
            sec_ciphers_set_enabled(NID_sms4_ecb, 0);
			sec_ciphers_set_enabled(NID_sms4_gcm, 0);
        } else {
            sec_ciphers_set_enabled(NID_sms4_ctr, 1);
            sec_ciphers_set_enabled(NID_sms4_cbc, 1);
            sec_ciphers_set_enabled(NID_sms4_ofb128, 1);
            sec_ciphers_set_enabled(NID_sms4_ecb, 1);
			sec_ciphers_set_enabled(NID_sms4_gcm, 1);
        }
#elif defined(KAE_920LITE)
        sec_ciphers_set_enabled(NID_sm4_cbc, i != 0);
        sec_ciphers_set_enabled(NID_sm4_ofb128, i != 0);
        sec_ciphers_set_enabled(OBJ_sn2nid("SM4-GCM"), i != 0);
#else
        if (i == 0) {
            sec_ciphers_set_enabled(NID_sm4_ctr, 0);
            sec_ciphers_set_enabled(NID_sm4_cbc, 0);
            sec_ciphers_set_enabled(NID_sm4_ofb128, 0);
            sec_ciphers_set_enabled(NID_sm4_ecb, 0);
        } else {
            sec_ciphers_set_enabled(NID_sm4_ctr, 1);
            sec_ciphers_set_enabled(NID_sm4_cbc, 1);
            sec_ciphers_set_enabled(NID_sm4_ofb128, 1);
            sec_ciphers_set_enabled(NID_sm4_ecb, 1);
        }
#endif
        break;
#endif
	default:
		US_WARN("CTRL command not implemented\n");
		return 0;
	}

	return 1;
}

static int uadk_destroy(ENGINE *e)
{
    kae_checking_q_sync_destroy();
#ifdef KAE
	if (uadk_cipher_nosva)
		sec_ciphers_free_ciphers();
	if (uadk_digest_nosva)
		sec_digests_free_methods();
	if (uadk_rsa_nosva)
		hpre_destroy();
#ifdef KAE_920LITE
	if (uadk_ecdsa_nosva)
		hpre_destroy_ecdsa();
#else
	if (uadk_dh_nosva)
		hpre_dh_destroy();
#endif
#endif
	kae_debug_close_log();
#ifndef KAE_920LITE
#ifndef KAE_GMSSL //gmssl仅在920支持
	if (uadk_cipher)
		uadk_e_destroy_ciphers();
	if (uadk_digest)
		uadk_e_destroy_digest();
	if (uadk_rsa)
		uadk_e_destroy_rsa();
	if (uadk_ecc)
		uadk_e_destroy_ecc();
	if (uadk_dh)
		uadk_e_destroy_dh();
#endif

	async_poll_task_free();
	pthread_mutex_lock(&uadk_engine_mutex);
	uadk_inited = 0;
	pthread_mutex_unlock(&uadk_engine_mutex);
#endif

	return 1;
}

static int uadk_init(ENGINE *e)
{
#if defined(KAE_GMSSL) || defined(KAE_920LITE)
    return 1;
#else
	int ret;

	pthread_mutex_lock(&uadk_engine_mutex);
	if (uadk_inited) {
		pthread_mutex_unlock(&uadk_engine_mutex);
		return 1;
	}

	if (uadk_cipher || uadk_digest || uadk_rsa || uadk_dh || uadk_ecc) {
		ret = async_module_init();
		if (!ret) {
			pthread_mutex_unlock(&uadk_engine_mutex);
			fprintf(stderr, "failed to init async module!\n");
			return 0;
		}
	}

	if (uadk_digest)
		uadk_e_digest_lock_init();
	if (uadk_cipher)
		uadk_e_cipher_lock_init();
	if (uadk_rsa)
		uadk_e_rsa_lock_init();
	if (uadk_dh)
		uadk_e_dh_lock_init();
	if (uadk_ecc)
		uadk_e_ecc_lock_init();

	uadk_inited = 1;
	pthread_mutex_unlock(&uadk_engine_mutex);

	return 1;
#endif
}

static int uadk_finish(ENGINE *e)
{
	return 1;
}

#ifndef KAE_920LITE
static void engine_init_child_at_fork_handler(void)
{
	US_DEBUG("call engine_init_child_at_fork_handler");
	int ret;

	ret = async_module_init();
	if (!ret)
		fprintf(stderr, "failed to init child async module!\n");
}
#endif


static void bind_kae_soft_alg(ENGINE *e, kae_alg_type_e kae_alg_type, int dev_num)
{
	if (dev_num == 0) {
		US_DEBUG("%s queue run out, switch to soft", get_alg_string(kae_alg_type));
	} else {
		US_DEBUG("%s wd_get_nosva_dev_num faild, no availiable dev, switch to soft", get_alg_string(kae_alg_type));
	}

    switch(kae_alg_type) {
        case KAE_SM2_TYPE:
			set_sm2_pkey_soft();
            break;
        case KAE_CIPHER_TYPE:
			ENGINE_set_ciphers(e, sec_engine_soft_ciphers);
            break;
		case KAE_DIGEST_TYPE:
#if OPENSSL_VERSION_NUMBER < 0x30000000L
			ENGINE_set_digests(e, sec_engine_soft_digests);
#else
			/* OpenSSL 3 provider fallback must not be intercepted by a
			 * legacy digest method when no digest device is available. */
#endif
			break;
		case KAE_RSA_TYPE:
			ENGINE_set_RSA(e, RSA_get_default_method());
            break;
		case KAE_DH_TYPE:
			ENGINE_set_DH(e, DH_get_default_method());
            break;
        default:
            break;
    }
}

#ifdef KAE
static void bind_fn_kae_alg(ENGINE *e)
{
	US_DEBUG("start bind_fn_kae_alg (bind v1 algs)");
	int dev_num;

#ifndef KAE_GMSSL
	dev_num = wd_get_nosva_dev_num("sm2");
	if (dev_num > 0) {
		if (!hpre_module_sm2_init()){
			fprintf(stderr, "uadk bind sm2 failed\n");
		} else {
			uadk_sm2_nosva = 1;
			US_DEBUG("ENGINE_set_pkey_meths sm2 successed (bind v1 sm2)");
		}
	} else {
        bind_kae_soft_alg(e, KAE_SM2_TYPE, dev_num);
    }
#endif

#ifdef KAE_920LITE
	/* Register SM4-GCM by name even if the queue is temporarily unavailable. */
	if (!cipher_module_init() || !ENGINE_set_ciphers(e, sec_engine_ciphers))
		fprintf(stderr, "uadk bind cipher failed\n");
	else
		uadk_cipher_nosva = 1;
#else
	dev_num = wd_get_nosva_dev_num("cipher");
	if (dev_num > 0) {
		cipher_module_init();
		if (!ENGINE_set_ciphers(e, sec_engine_ciphers)){
			fprintf(stderr, "uadk bind cipher failed\n");
		} else {
			uadk_cipher_nosva = 1;
			US_DEBUG("ENGINE_set_ciphers successed (bind v1 cipher)");
		}
	} else {
        bind_kae_soft_alg(e, KAE_CIPHER_TYPE, dev_num);
    }
#endif

	dev_num = wd_get_nosva_dev_num("digest");
	if (dev_num > 0) {
		digest_module_init();
		if (!ENGINE_set_digests(e, sec_engine_digests)){
			fprintf(stderr, "uadk bind digest failed\n");
		} else {
			uadk_digest_nosva = 1;
			US_DEBUG("ENGINE_set_digests successed (bind v1 digest)");
		}
	} else {
        bind_kae_soft_alg(e, KAE_DIGEST_TYPE, dev_num);
    }

	dev_num = wd_get_nosva_dev_num("rsa");
	if (dev_num > 0) {
		hpre_module_init();
		if (!ENGINE_set_RSA(e, hpre_get_rsa_methods())){
			fprintf(stderr, "uadk bind rsa failed\n");
		} else {
			uadk_rsa_nosva = 1;
			US_DEBUG("ENGINE_set_RSA successed (bind v1 rsa)");
		}
	} else {
        bind_kae_soft_alg(e, KAE_RSA_TYPE, dev_num);
    }

#ifdef KAE_920LITE
	/* HMAC and SM2 do not depend on the availability of an RSA queue. */
	ENGINE_set_pkey_meths(e, hpre_pkey_meths);
	if (wd_get_nosva_dev_num("ecdsa") > 0)
		uadk_ecdsa_nosva = hpre_bind_ecdsa(e);
#else
	if (uadk_rsa_nosva)
		ENGINE_set_pkey_meths(e, hpre_pkey_meths);
	dev_num = wd_get_nosva_dev_num("dh");
	if (dev_num > 0) {
		hpre_module_dh_init();
		if (!ENGINE_set_DH(e, hpre_get_dh_methods())){
			fprintf(stderr, "uadk bind dh failed\n");
		} else {
			uadk_dh_nosva = 1;
			US_DEBUG("ENGINE_set_DH successed (bind v1 dh)");
		}
	} else {
        bind_kae_soft_alg(e, KAE_DH_TYPE, dev_num);
    }
#endif
}
#endif

#ifndef KAE_920LITE
struct uacce_dev *uadk_get_accel_dev(const char *alg_name)
{
	struct uacce_dev *dev;
	dev = wd_get_accel_dev(alg_name);
	if(dev && !(dev->flags & UACCE_DEV_SVA)){
		free(dev);
		dev = NULL;
	}
	return dev;
}

#ifndef KAE_GMSSL //gmssl仅在920支持
static void bind_fn_uadk_alg(ENGINE *e)
{
	US_DEBUG("start bind_fn_uadk_alg (bind v2 algs)");
	struct uacce_dev *dev;

	dev = uadk_get_accel_dev("cipher");
	if (dev) {
		if (!uadk_e_bind_ciphers(e)){
			fprintf(stderr, "uadk bind cipher failed\n");
		} else {
			uadk_cipher = 1;
			US_DEBUG("uadk_e_bind_cipher successed (bind v2 cipher)");
		}
		free(dev);
	} else {
		US_DEBUG("cipher use wd_get_accel_dev faild ,no availiable dev_num");
	}

	dev = uadk_get_accel_dev("digest");
	if (dev) {
		if (!uadk_e_bind_digest(e)){
			fprintf(stderr, "uadk bind digest failed\n");
		} else {
			uadk_digest = 1;
			US_DEBUG("uadk_e_bind_digest successed (bind v2 digest)");
		}
		free(dev);
	} else {
		US_DEBUG("digest use wd_get_accel_dev faild ,no availiable dev_num");
	}

	dev = uadk_get_accel_dev("rsa");
	if (dev) {
		if (!uadk_e_bind_rsa(e)){
			fprintf(stderr, "uadk bind rsa failed\n");
		} else {
			uadk_rsa = 1;
			US_DEBUG("uadk_e_bind_rsa successed (bind v2 rsa)");
		}
		free(dev);
	} else {
		US_DEBUG("rsa use wd_get_accel_dev faild ,no availiable dev_num");
	}

	dev = uadk_get_accel_dev("dh");
	if (dev) {
		if (!uadk_e_bind_dh(e)){
			fprintf(stderr, "uadk bind dh failed\n");
		} else {
			uadk_dh = 1;
			US_DEBUG("uadk_e_bind_dh successed (bind v2 dh)");
		}
		free(dev);
	} else {
		US_DEBUG("dh use wd_get_accel_dev faild ,no availiable dev_num");
	}

	/* find an ecc device, no difference for sm2/ecdsa/ecdh/x25519/x448 */
	dev = uadk_get_accel_dev("ecdsa");
	if (dev) {
		if (!uadk_e_bind_ecc(e)){
			fprintf(stderr, "uadk bind ecc failed\n");
		} else {
			uadk_ecc = 1;
			US_DEBUG("uadk_e_bind_ecc successed (bind v2 ecc)");
		}
		free(dev);
	} else {
		US_DEBUG("ecdsa use wd_get_accel_dev faild ,no availiable dev_num");
	}
}
#endif
#endif
/*
 * Connect uadk_engine to OpenSSL engine library.
 */
static int bind_fn(ENGINE *e, const char *id)
{
	int ret;

	if (!ENGINE_set_id(e, engine_uadk_id) ||
	    !ENGINE_set_destroy_function(e, uadk_destroy) ||
	    !ENGINE_set_init_function(e, uadk_init) ||
	    !ENGINE_set_finish_function(e, uadk_finish) ||
	    !ENGINE_set_name(e, engine_uadk_name)) {
		fprintf(stderr, "bind failed\n");
		return 0;
	}


	kae_debug_init_log();
#ifdef KAE
	bind_fn_kae_alg(e);

#ifdef KAE_920LITE
	if (uadk_ecdsa_nosva || uadk_cipher_nosva || uadk_digest_nosva ||
	    uadk_rsa_nosva || uadk_sm2_nosva) {
#else
	if (uadk_cipher_nosva || uadk_digest_nosva || uadk_rsa_nosva ||
	    uadk_dh_nosva || uadk_sm2_nosva) {
#endif
		async_module_init_v1();
		pthread_atfork(NULL, NULL, engine_init_child_at_fork_handler_v1);
		US_INFO("enable nosva");
	}
#endif

#if !defined(KAE_GMSSL) && !defined(KAE_920LITE)
	bind_fn_uadk_alg(e);

	if (uadk_cipher || uadk_digest || uadk_rsa || uadk_dh || uadk_ecc) {
		pthread_atfork(NULL, NULL, engine_init_child_at_fork_handler);
		US_INFO("enable sva");
	}
#endif

	ret = ENGINE_set_ctrl_function(e, uadk_engine_ctrl);
	if (ret != 1) {
		fprintf(stderr, "failed to set ctrl function\n");
		return 0;
	}

	ret = ENGINE_set_cmd_defns(e, g_uadk_cmd_defns);
	if (ret != 1) {
		fprintf(stderr, "failed to set defns\n");
		return 0;
	}

	return 1;
}

IMPLEMENT_DYNAMIC_CHECK_FN()
IMPLEMENT_DYNAMIC_BIND_FN(bind_fn)
