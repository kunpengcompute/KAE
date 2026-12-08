#!/bin/bash
set -e
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/common.sh"

KAE_PROVIDER_LIBDIR=/usr/local/lib/provider

function remove_provider_rpath()
{
    local module="$1"
    local dynamic
    local path_tag='\((RPATH|RUNPATH)\)'

    dynamic="$(LC_ALL=C readelf -dW "$module")"
    if ! grep -Eq "$path_tag" <<< "$dynamic"; then
        return
    fi

    kae_require_cmd chrpath
    chrpath -d "$module"
    dynamic="$(LC_ALL=C readelf -dW "$module")"
    if grep -Eq "$path_tag" <<< "$dynamic"; then
        kae_die "RPATH or RUNPATH remains in $module"
    fi
}

function compile_provider()
{
    local openssl_install_path="${1:-}"
    local uadk_pkgconfig="${2:-}"
    local openssl_version

    if [ -z "$openssl_install_path" ]; then
        openssl_install_path="$(dirname "$(dirname "$(command -v openssl)")")"
    fi
    openssl_install_path="$(cd "$openssl_install_path" && pwd)"
    [ -f "$openssl_install_path/include/openssl/opensslv.h" ] ||
        kae_die "OpenSSL headers not found under $openssl_install_path"
    [ -x "$openssl_install_path/bin/openssl" ] ||
        kae_die "OpenSSL executable not found under $openssl_install_path"

    export LD_LIBRARY_PATH="$openssl_install_path/lib64:$openssl_install_path/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
    export PKG_CONFIG_PATH="${uadk_pkgconfig:+$uadk_pkgconfig:}$openssl_install_path/lib64/pkgconfig:$openssl_install_path/lib/pkgconfig:/usr/local/lib/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
    openssl_version="$("$openssl_install_path/bin/openssl" version)"
    case "$openssl_version" in
        "OpenSSL 3."*) ;;
        *) kae_die "KAE provider requires OpenSSL 3.x; found: $openssl_version" ;;
    esac
    cd "${SRC_PATH}/KAEOpensslProvider"
    autoreconf -fi
    ./configure --prefix="$openssl_install_path" --libdir="$KAE_PROVIDER_LIBDIR" \
        --enable-kae --with-openssl_install_dir="$openssl_install_path"
    if [ -n "$uadk_pkgconfig" ]; then
        # A source archive can contain objects from an earlier source build.
        make clean
    fi
    make -j"$(kae_jobs)"
    remove_provider_rpath src/.libs/kae_provider.so
}

function stage_provider_for_rpm()
{
    local uadk_stage="${KAE_BUILD%/}/uadk"
    local uadk_pkgconfig="$uadk_stage/pkgconfig"
    local output="$KAE_BUILD/KAEOpensslProvider/lib"

    [ -f "$uadk_pkgconfig/libwd.pc" ] && [ -f "$uadk_pkgconfig/libwd_crypto.pc" ] ||
        kae_die "RPM provider build requires staged UADK pkg-config files"
    [ -f "$uadk_stage/lib/libwd.so" ] && [ -f "$uadk_stage/lib/libwd_crypto.so" ] ||
        kae_die "RPM provider build requires staged UADK libraries"
    [ -f "$KAE_BUILD_HEAD/uadk/v1/wd.h" ] ||
        kae_die "RPM provider build requires staged UADK v1 headers"

    export CPPFLAGS="-I$KAE_BUILD_HEAD${CPPFLAGS:+ $CPPFLAGS}"
    compile_provider "$1" "$uadk_pkgconfig"
    mkdir -p "$output"
    # OpenSSL loads the unversioned name. Copy the ELF, not a libtool symlink or .la file.
    install -m 755 src/.libs/kae_provider.so "$output/kae_provider.so"
}

function provider_is_rpm_owned()
{
    command -v rpm >/dev/null 2>&1 &&
        rpm -qf "$KAE_PROVIDER_LIBDIR/kae_provider.so" >/dev/null 2>&1
}

function clean_provider()
{
    cd "${SRC_PATH}/KAEOpensslProvider"
    if [ -f Makefile ]; then
        if provider_is_rpm_owned; then
            kae_info "Leaving the RPM-managed KAE provider installed; use rpm -e kae-provider to remove it"
        else
            make uninstall
        fi
        make clean
    fi
}

case "${1:-}" in
    ossl_provider)
        if [ "${2:-}" = clean ]; then
            clean_provider
        else
            if provider_is_rpm_owned; then
                kae_die "Uninstall the RPM-managed KAE provider before installing it from source"
            fi
            compile_provider "${2:-}"
            make install
            # Libtool can relink the module during installation.
            remove_provider_rpath "${DESTDIR:-}${KAE_PROVIDER_LIBDIR}/kae_provider.so"
        fi
        ;;
    stage_rpm)
        stage_provider_for_rpm "${2:-/usr}"
        ;;
    *) kae_die "Usage: bash build.sh ossl_provider [OpenSSL-prefix|clean]" ;;
esac
