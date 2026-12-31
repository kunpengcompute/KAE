KAE_VERSION_FILE = $(top_srcdir)/../VERSION
KAE_VERSION_SCRIPT = $(top_srcdir)/../scripts/kae-version.sh
KAE_LIBTOOL_VERSION = $(shell sh "$(KAE_VERSION_SCRIPT)" --libtool)
ACLOCAL_AMFLAGS = -I m4
AUTOMAKE_OPTIONS = subdir-objects

if WD_KAE_920LITE
# Use the same external v1 headers and libwd selected by configure.
WD_CFLAGS = $(includes_openssl) -DKAE_920LITE
else
DEPSHEADDIR = $(CURDIR)/../../kae_build/head/
WD_CFLAGS = -I$(DEPSHEADDIR)
WD_CFLAGS += $(includes_openssl)
WD_CFLAGS += -I$(DEPSHEADDIR)/uadk
WD_CFLAGS += -I$(DEPSHEADDIR)/uadk/v1
AM_LDFLAGS = -L$(DEPSHEADDIR)/../lib
endif

if WD_KAE_BORINGSSL
kae_bssl_la_LIBADD=-ldl $(WD_LIBS) -lpthread
kae_bssl_la_LDFLAGS=-module -version-number $(KAE_LIBTOOL_VERSION)
# Extend Automake's dependencies; never replace its .la link rule.
EXTRA_kae_bssl_la_DEPENDENCIES = $(KAE_VERSION_FILE) $(KAE_VERSION_SCRIPT)
kae_bssl_la_CFLAGS=$(WD_CFLAGS)
lib_LTLIBRARIES=kae_bssl.la
kae_bssl_la_CFLAGS += -DKAE_BORINGSSL
kae_bssl_la_CFLAGS += $(lib_boringssl)

if WD_KAE
kae_bssl_la_SOURCES = utils/engine_config.c \ 
		 utils/engine_utils.c \
         utils/engine_log.c \
		 v1/alg/pkey/hpre_rsa.c \
		 v1/alg/pkey/hpre_rsa_soft.c \
		 v1/alg/pkey/hpre_rsa_utils.c \
		 v1/alg/pkey/hpre_wd.c \
		 v1/wdmngr/wd_alg_queue.c \
		 v1/wdmngr/wd_queue_memory.c \
		 v1/utils/engine_opensslerr.c \
		 bssl/e_bssl.c \
		 bssl/alg/bssl_rsa.c
endif

kae_bssl_includedir = /usr/local/boringssl/include
kae_bssl_include_HEADERS = bssl/kae_bssl.h

else  #WD_KAE_BORINGSSL

kae_la_LIBADD=-ldl $(WD_LIBS) -lpthread
kae_la_LDFLAGS=-module -version-number $(KAE_LIBTOOL_VERSION)
EXTRA_kae_la_DEPENDENCIES = $(KAE_VERSION_FILE) $(KAE_VERSION_SCRIPT)
kae_la_CFLAGS=$(WD_CFLAGS)
lib_LTLIBRARIES=kae.la

if WD_KAE_GMSSL
kae_la_CFLAGS += -DKAE_GMSSL
kae_la_CFLAGS += -I v1/alg/ciphers/sw
kae_la_CFLAGS += -I v1/alg/ciphers/
kae_la_SOURCES=v2/utils/uadk_utils.c e_uadk.c v2/async/uadk_async.c \
		utils/engine_log.c utils/engine_config.c utils/engine_utils.c
kae_la_SOURCES+=v1/alg/ciphers/sw/e_sms4_gcm.c
kae_la_SOURCES+=v1/alg/ciphers/sw/vpsms4_ex-armv8.s
else
kae_la_SOURCES=e_uadk.c utils/sm2_soft_provider.c utils/engine_log.c utils/engine_config.c utils/engine_utils.c
if !WD_KAE_920LITE
kae_la_SOURCES+=v2/utils/uadk_utils.c v2/alg/ciphers/uadk_cipher.c v2/alg/digest/uadk_digest.c v2/async/uadk_async.c \
		v2/alg/rsa/uadk_rsa.c v2/alg/pkey/uadk_sm2.c v2/alg/pkey/uadk_pkey.c v2/alg/dh/uadk_dh.c v2/alg/pkey/uadk_ec.c v2/alg/pkey/uadk_ecx.c \
		v2/alg/ciphers/uadk_aead.c v2/alg/ciphers/uadk_cipher_adapter.c
endif
endif #WD_KAE_GMSSL

if WD_KAE_TONGSUO
kae_la_CFLAGS += -DKAE_TONGSUO
endif

AUTOMAKE_OPTIONS = subdir-objects

if WD_KAE
kae_la_CFLAGS += -DKAE
kae_la_SOURCES+=v1/alg/ciphers/sec_ciphers.c \
		 v1/alg/ciphers/sec_ciphers_soft.c \
		 v1/alg/ciphers/sec_ciphers_utils.c \
		 v1/alg/ciphers/sec_ciphers_wd.c \
		 v1/alg/ciphers/sec_ciphers_aead.c\
		 v1/alg/digests/sec_digests.c \
		 v1/alg/digests/sec_digests_soft.c \
		 v1/alg/digests/sec_digests_wd.c \
		 v1/alg/pkey/hpre_rsa.c \
		 v1/alg/pkey/hpre_rsa_soft.c \
		 v1/alg/pkey/hpre_rsa_utils.c \
		 v1/alg/pkey/hpre_wd.c \
		 v1/wdmngr/wd_alg_queue.c \
		 v1/wdmngr/wd_queue_memory.c \
		 v1/utils/engine_check.c \
		 v1/utils/engine_fork.c \
		 v1/utils/engine_opensslerr.c \
		 v1/async/async_callback.c \
		 v1/async/async_event.c \
		 v1/async/async_poll.c \
		 v1/async/async_task_queue.c

if WD_KAE_920LITE
kae_la_SOURCES+=v1/alg/pkey/hpre_ecdsa.c
else
kae_la_SOURCES+=v1/alg/dh/hpre_dh.c v1/alg/dh/hpre_dh_soft.c v1/alg/dh/hpre_dh_wd.c
endif

if !WD_KAE_GMSSL
kae_la_SOURCES+=v1/alg/pkey/hpre_sm2.c
endif

if WD_ASM
kae_la_CFLAGS += -DKAE_ASM
kae_la_SOURCES+=v1/alg/ciphers/asm/ce_sm4.c\
		v1/alg/ciphers/asm/sm4-armv8.S
endif

endif #WD_KAE

endif #WD_KAE_BORINGSSL
