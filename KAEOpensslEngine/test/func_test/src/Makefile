# SPDX-License-Identifier: Apache-2.0
# make [PLATFORM=kunpeng|920lite] [UTESTCONF_TEST_ASYNC_CIPHER=y ...]
PLATFORM ?= kunpeng
ROOT := $(abspath ../../../..)
override PLATFORM_OBJDIR := $(ROOT)/kae_build/engine-ut/$(PLATFORM)
DEFAULT_GTEST_DIR := ../../gtest-download/googletest-release-1.11.0/googletest
GTEST_DIR ?= $(DEFAULT_GTEST_DIR)
OPENSSL_PREFIX ?= /usr
OPENSSL_LIBDIR ?= $(if $(wildcard $(OPENSSL_PREFIX)/lib64/libcrypto.so),$(OPENSSL_PREFIX)/lib64,$(OPENSSL_PREFIX)/lib)

ifeq ($(PLATFORM),920lite)
OUT := $(ROOT)/kae_output/920lite
TARGET := $(OUT)/kaetest
PLATFORM_FLAGS := -DKAE_920LITE
# Match the libstdc++ ABI on the 920Lite module.
GLIBCXX_USE_CXX11_ABI ?= 0
else ifeq ($(PLATFORM),kunpeng)
TARGET := kaetest
GLIBCXX_USE_CXX11_ABI ?= default
else
$(error PLATFORM must be kunpeng or 920lite)
endif

# GoogleTest and all its callers must use the same std::string ABI.
ifeq ($(GLIBCXX_USE_CXX11_ABI),0)
CXX_ABI_FLAGS := -D_GLIBCXX_USE_CXX11_ABI=0
else ifeq ($(GLIBCXX_USE_CXX11_ABI),1)
CXX_ABI_FLAGS := -D_GLIBCXX_USE_CXX11_ABI=1
else ifneq ($(GLIBCXX_USE_CXX11_ABI),default)
$(error GLIBCXX_USE_CXX11_ABI must be default, 0 or 1)
endif
override OBJDIR := $(PLATFORM_OBJDIR)$(if $(CXX_ABI_FLAGS),/abi-$(GLIBCXX_USE_CXX11_ABI))

# Keep the legacy switches. ALL=y never adds suites from another platform.
RSA_NORMAL := testsuit_rsa.cpp
RSA_QUEUE := test_rsa_queue.cpp
RSA_MULTI := test_rsa_multithread_queue.cpp
SM3_NORMAL := testsuit_sm3_digest.cpp
SM3_QUEUE := test_sm3_queue.cpp
SM3_MULTI := test_sm3_multithread_queue.cpp
SM4_NORMAL := testsuit_sm4_cipher.cpp
SM4_QUEUE := test_sm4_queue.cpp
SM4_MULTI := test_sm4_multithread_queue.cpp
ASYNC_CIPHER := testsuit_cihper.cpp
ASYNC_DIGEST := testsuit_digest.cpp
AES := testsuit_aes.cpp
SM4_AES_MULTITHREAD := testsuit_sm4_aes_multithread.cpp
DH := test_dh.cpp
AEAD := testsuit_aead.cpp
PKEY := testsuit_pkey.cpp

SUITES := RSA_NORMAL RSA_QUEUE RSA_MULTI SM3_NORMAL SM3_QUEUE SM3_MULTI \
          SM4_NORMAL SM4_QUEUE SM4_MULTI ASYNC_CIPHER ASYNC_DIGEST AES SM4_AES_MULTITHREAD
ifeq ($(PLATFORM),kunpeng)
SUITES += DH
else
SUITES += AEAD PKEY
endif
ifneq ($(ALL),y)
ifneq ($(filter UTESTCONF_TEST_%,$(.VARIABLES)),)
SUITES := $(foreach s,$(SUITES),$(if $(filter y,$(UTESTCONF_TEST_$(s))),$(s)))
endif
endif

SOURCES := test_main.cpp testsuit_common.cpp $(foreach s,$(SUITES),$($(s)))
ifeq ($(PLATFORM),920lite)
SOURCES += queue_test.cpp
# Only the pool observer needs the opaque UADK declaration.
$(OBJDIR)/queue_test.o: override CPPFLAGS += -Iopaque
endif
OBJECTS := $(addprefix $(OBJDIR)/,$(SOURCES:.cpp=.o)) $(OBJDIR)/gtest-all.o
CHECK_OBJECTS := $(addprefix $(OBJDIR)/,test_helpers.o testsuit_common.o gtest-all.o)
CXXFLAGS ?= -g -Wall -Wextra -std=c++11
CXX_COMPILE_FLAGS = $(CPPFLAGS) $(CXXFLAGS) $(CXX_ABI_FLAGS) -I$(OPENSSL_PREFIX)/include -I$(GTEST_DIR)/include
LDLIBS := -lssl -lcrypto -pthread
ifeq ($(PLATFORM),920lite)
LDLIBS += -ldl
endif

.PHONY: all objs check clean cleanall rebuild FORCE
all: $(TARGET)
objs: $(OBJECTS)

$(OBJDIR):
	mkdir -p "$@"

$(GTEST_DIR)/src/gtest-all.cc:
ifeq ($(GTEST_DIR),$(DEFAULT_GTEST_DIR))
	sh ../../gtest-download/download.sh
else
	@echo "GTEST_DIR must contain src/gtest-all.cc: $(GTEST_DIR)" >&2
	@exit 1
endif

$(OBJDIR)/gtest-all.o: $(GTEST_DIR)/src/gtest-all.cc Makefile | $(OBJDIR)
	$(CXX) $(CXX_COMPILE_FLAGS) -I$(GTEST_DIR) -pthread -c $< -o $@

$(OBJDIR)/%.o: %.cpp Makefile | $(OBJDIR) $(GTEST_DIR)/src/gtest-all.cc
	$(CXX) $(CXX_COMPILE_FLAGS) $(PLATFORM_FLAGS) -pthread -MMD -MP -c $< -o $@

# Relink even when a subset of previously built suites is selected.
ifneq ($(strip $(SUITES)),)
$(TARGET): $(OBJECTS) FORCE
	mkdir -p "$(@D)"
	$(CXX) $(CXXFLAGS) $(LDFLAGS) -L$(OPENSSL_LIBDIR) -o $@ $(OBJECTS) $(LDLIBS)
else
$(TARGET): FORCE
	@echo "No suites selected for $(PLATFORM)" >&2
	@exit 1
endif

# Exercise the harness without an engine, a board or a UADK installation.
$(OBJDIR)/test_helpers: $(CHECK_OBJECTS)
	$(CXX) $(CXX_COMPILE_FLAGS) $(LDFLAGS) -L$(OPENSSL_LIBDIR) \
	    -o $@ $(GTEST_DIR)/src/gtest_main.cc $^ $(LDLIBS)

check: $(TARGET) $(OBJDIR)/test_helpers
	$(abspath $(TARGET)) --platform $(PLATFORM) --gtest_list_tests > $(OBJDIR)/cases.list
ifeq ($(PLATFORM),920lite)
	! grep -Ei 'DHTest|md5|ctr|ecb|xts' $(OBJDIR)/cases.list
	$(abspath $(TARGET)) --platform 920lite --sec-threads=10 --gtest_list_tests > $(OBJDIR)/cases-sec10.list
	cmp $(OBJDIR)/cases.list $(OBJDIR)/cases-sec10.list
	@$(abspath $(TARGET)) --gtest_list_tests --sec-threads 0 >/dev/null 2>&1; test $$? -eq 2
	@$(abspath $(TARGET)) --gtest_list_tests --sec-threads 1 --sec-threads=10 >/dev/null 2>&1; test $$? -eq 2
endif
	$(OBJDIR)/test_helpers

ifeq ($(PLATFORM),920lite)
# Optional Linux board tools. Only these two executables interpose libwd calls.
UADK_PREFIX ?= /usr/local
UADK_INCLUDEDIR ?= $(UADK_PREFIX)/include/uadk/v1
UADK_LIBDIR ?= $(UADK_PREFIX)/lib
BOARD_TOOLS := $(OUT)/kaetest_hw $(OUT)/kae-v1-test
BOARD_LIBS := -L$(UADK_LIBDIR) -Wl,--no-as-needed -lwd -Wl,--as-needed -ldl
HW_OBJECTS := $(filter-out $(OBJDIR)/testsuit_common.o,$(OBJECTS)) \
              $(OBJDIR)/common_hw.o $(OBJDIR)/engine_probe.o

.PHONY: board sdk
board: all $(BOARD_TOOLS)

sdk: | $(OBJDIR)
	@test -f "$(UADK_INCLUDEDIR)/wd.h" && test -f "$(UADK_LIBDIR)/libwd.so" || \
	    { echo "Set UADK_PREFIX or UADK_INCLUDEDIR and UADK_LIBDIR to the 920lite v1 SDK" >&2; exit 1; }
	mkdir -p $(OBJDIR)/include/uadk $(OUT)
	ln -sfn "$(abspath $(UADK_INCLUDEDIR))" $(OBJDIR)/include/uadk/v1

$(OBJDIR)/engine_%.o: ../../v1/engine_%.c Makefile sdk
	$(CC) -I$(OBJDIR)/include -I../../../src -I$(OPENSSL_PREFIX)/include $(CPPFLAGS) \
	    $(PLATFORM_FLAGS) $(CFLAGS) -std=gnu11 -Wall -Wextra -pthread -c $< -o $@

$(OBJDIR)/common_hw.o: testsuit_common.cpp Makefile | $(OBJDIR) $(GTEST_DIR)/src/gtest-all.cc
	$(CXX) $(CXX_COMPILE_FLAGS) $(PLATFORM_FLAGS) -DKAE_TEST_HARDWARE \
	    -pthread -MMD -MP -c $< -o $@

$(OUT)/kaetest_hw: $(HW_OBJECTS) FORCE
	@test -z "$(filter-out $(SUITES),ASYNC_CIPHER ASYNC_DIGEST RSA_NORMAL AEAD PKEY)" || \
	    { echo "Incomplete hardware tests. Build with ALL=y board" >&2; exit 1; }
	$(CXX) $(CXXFLAGS) $(LDFLAGS) -L$(OPENSSL_LIBDIR) -rdynamic -o $@ $(HW_OBJECTS) $(LDLIBS) $(BOARD_LIBS)

$(OUT)/kae-v1-test: $(OBJDIR)/engine_regression.o
	$(CC) $(LDFLAGS) -L$(OPENSSL_LIBDIR) -rdynamic -o $@ $< -lcrypto -pthread $(BOARD_LIBS)

-include $(OBJDIR)/common_hw.d
endif

clean cleanall:
	rm -f "$(TARGET)" $(BOARD_TOOLS)
	rm -rf "$(PLATFORM_OBJDIR)"

rebuild: clean
	$(MAKE) all

-include $(OBJECTS:.o=.d) $(OBJDIR)/test_helpers.d
