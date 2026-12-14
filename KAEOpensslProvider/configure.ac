AC_PREREQ([2.69])
# m4_include lets autom4te track VERSION and invalidate its cached expansion.
m4_define([kae_release_version], m4_normalize(m4_include([../VERSION])))
m4_syscmd([sh ../scripts/kae-version.sh >/dev/null])
m4_if(m4_sysval, [0], [], [m4_fatal([Cannot read the root KAE VERSION])])
AC_INIT([kae_provider], [kae_release_version])
AC_CONFIG_SRCDIR([src/Makefile.am])

# Configure checks also link executables.
unset LD_RUN_PATH
AS_IF([! "$SHELL" "$srcdir/src/link_provider.sh" true $CPPFLAGS $CFLAGS $LDFLAGS $LIBS],
      [AC_MSG_ERROR([invalid Provider build flags])])

AM_INIT_AUTOMAKE([1.10 no-define foreign])
AM_PROG_AS([AS])


AC_CONFIG_MACRO_DIR([m4])
AC_CONFIG_HEADERS([config.h])

AC_PROG_CC
# Libtool uses the configured compiler driver for the shared module link.
provider_srcdir="$(cd "$srcdir" && pwd)"
CC="$SHELL $provider_srcdir/src/link_provider.sh $CC"
AC_PROG_LIBTOOL
AM_PROG_LIBTOOL
# Keep dependency library directories out of the Provider's ELF dynamic section.
hardcode_into_libs=no

# 定义命令行参数
AC_ARG_ENABLE([kae], [AS_HELP_STRING([--enable-kae], [Enable kae support])], [enable_kae="yes"], [enable_kae="no"])

# 设置条件变量
AM_CONDITIONAL([WD_KAE], [test "$enable_kae" = "yes"])
AM_CONDITIONAL([WD_ENGINE], [test "$enable_provider" = "yes"])

# 通过命令传入openssl的安装路径，不然就用默认的
AC_ARG_WITH(openssl_install_dir,
              AS_HELP_STRING([--with-openssl_install_dir],
                             [Path to where the OpenSSL3.0 are installed to.]))
AC_SUBST(with_openssl_install_dir)

AC_SUBST([includes_openssl], ["-I\$(with_openssl_install_dir)/include"])

PKG_CHECK_MODULES([WD], [libwd libwd_crypto], [with_wd=yes])
AM_CONDITIONAL(HAVE_WD, [test "$with_wd" != "no"])

PKG_CHECK_MODULES(libcrypto, libcrypto < 3.0 libcrypto >= 1.1,
		  [with_crypto=yes], [with_crypto=no])
AM_CONDITIONAL(HAVE_CRYPTO, test "$with_crypto" != "no")

PKG_CHECK_MODULES(libcrypto, libcrypto >= 3.0,
		  [with_crypto3=yes], [with_crypto3=no])
AM_CONDITIONAL(HAVE_CRYPTO3, test "$with_crypto3" != "no")

AC_CONFIG_FILES([
	Makefile
	src/Makefile])
AC_OUTPUT
