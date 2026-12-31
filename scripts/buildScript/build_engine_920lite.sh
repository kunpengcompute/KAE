#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Build the 920Lite engine for deployment on the module, without installing on the host.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/common.sh"

output="$SRC_PATH/kae_output/920lite"
if [ "$#" -eq 1 ] && [ "$1" = clean ]; then
    rm -f -- "$output/kae.so" "$output/engine_smoke"
    exit 0
fi
if [ "$#" -ne 0 ]; then
    echo "Usage: UADK_PREFIX=/opt/920lite [OPENSSL_PREFIX=/usr] bash build.sh engine_920lite [clean]"
    echo "Override UADK_INCLUDEDIR (directory containing wd.h), UADK_LIBDIR or OPENSSL_LIBDIR as needed."
    case "$1" in
        -h|--help) exit 0 ;;
        *) exit 1 ;;
    esac
fi

# Resolve paths relative to the caller before switching to the build tree.
UADK_PREFIX=${UADK_PREFIX:-/usr/local}
UADK_INCLUDEDIR=${UADK_INCLUDEDIR:-$UADK_PREFIX/include/uadk/v1}
UADK_LIBDIR=${UADK_LIBDIR:-$UADK_PREFIX/lib}
OPENSSL_PREFIX=${OPENSSL_PREFIX:-/usr}
for header in wd.h wd_rsa.h wd_ecc.h wd_bmm.h wd_cipher.h wd_aead.h wd_digest.h; do
    [ -f "$UADK_INCLUDEDIR/$header" ] || kae_die "Missing $UADK_INCLUDEDIR/$header. Set UADK_INCLUDEDIR to the 920Lite UADK v1 header directory."
done
[ -f "$UADK_LIBDIR/libwd.so" ] || kae_die "Missing $UADK_LIBDIR/libwd.so. Set UADK_LIBDIR."
[ -f "$OPENSSL_PREFIX/include/openssl/engine.h" ] && [ -f "$OPENSSL_PREFIX/include/openssl/opensslv.h" ] ||
    kae_die "Set OPENSSL_PREFIX to an OpenSSL 1.1.1 installation with engine support."
UADK_INCLUDEDIR=$(realpath "$UADK_INCLUDEDIR")
UADK_LIBDIR=$(realpath "$UADK_LIBDIR")
OPENSSL_PREFIX=$(realpath "$OPENSSL_PREFIX")

# Leave system multiarch library lookup to the compiler for /usr.
if [ -z "${OPENSSL_LIBDIR:-}" ] && [ "$OPENSSL_PREFIX" != /usr ]; then
    OPENSSL_LIBDIR="$OPENSSL_PREFIX/lib"
    [ -f "$OPENSSL_LIBDIR/libcrypto.so" ] || OPENSSL_LIBDIR="$OPENSSL_PREFIX/lib64"
fi
if [ -n "${OPENSSL_LIBDIR:-}" ]; then
    [ -f "$OPENSSL_LIBDIR/libcrypto.so" ] || kae_die "Missing $OPENSSL_LIBDIR/libcrypto.so. Set OPENSSL_LIBDIR."
    OPENSSL_LIBDIR=$(realpath "$OPENSSL_LIBDIR")
    LDFLAGS="-L$OPENSSL_LIBDIR ${LDFLAGS:-}"
fi

# Copy only inputs so an existing in-tree Kunpeng configure or build cannot leak in.
mkdir -p "$output"
work=$(mktemp -d "$SRC_PATH/kae_output/.920lite.XXXXXX")
trap 'rm -rf -- "$work"' EXIT
cd "$SRC_PATH"
cp --parents VERSION scripts/kae-version.sh KAEOpensslEngine/{configure.ac,Makefile.am,test/920lite/engine_smoke.c} "$work"
find KAEOpensslEngine/src \( -name Makefile.am -o -name '*.[chSs]' \) -exec cp --parents -t "$work" {} +
mkdir -p "$work/include/uadk" "$work/KAEOpensslEngine/m4"
ln -s "$UADK_INCLUDEDIR" "$work/include/uadk/v1"

cd "$work/KAEOpensslEngine"
autoreconf -fi
CPPFLAGS="-I$work/include ${CPPFLAGS:-}" LDFLAGS="-L$UADK_LIBDIR ${LDFLAGS:-}" \
    ./configure --enable-kae-920lite --with-openssl_install_dir="$OPENSSL_PREFIX"
make -j"$(kae_jobs)" all engine_smoke
cp -L --remove-destination src/.libs/kae.so engine_smoke "$output/"
kae_info "Built $output/kae.so and $output/engine_smoke"
