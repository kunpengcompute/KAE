ACLOCAL_AMFLAGS = -I m4
AUTOMAKE_OPTIONS = foreign subdir-objects
CONFIGURE_DEPENDENCIES = $(top_srcdir)/../VERSION $(top_srcdir)/../scripts/kae-version.sh

if WD_KAE_920LITE
check_PROGRAMS = engine_smoke
engine_smoke_SOURCES = test/920lite/engine_smoke.c
engine_smoke_LDADD = -lcrypto
endif

if HAVE_CRYPTO
if HAVE_WD
SUBDIRS = src
endif
endif

if HAVE_CRYPTO3
if HAVE_WD
SUBDIRS = src
endif
endif
