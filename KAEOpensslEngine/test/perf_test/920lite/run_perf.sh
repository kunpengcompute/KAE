#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
set -efu
unset CDPATH

usage()
{
    echo "Usage: $0 [output.csv | --build-only | --check | --dry-run]"
    echo "On the module, set OPENSSL_LIBDIR to load that directory's libcrypto.so.1.1."
    echo "PERF_BACKEND=both (default), hw or sw. PERF_MS=3000 per operation and backend."
    echo "SEC_BYTES='1024 4096 65536' per message."
}

die()
{
    echo "$*" >&2
    exit 1
}

[ "$#" -le 1 ] || { usage >&2; exit 1; }
action=run
case ${1:-} in
    --build-only) action=build ;;
    --check) action=check ;;
    --dry-run) action=plan ;;
    -h|--help) usage; exit 0 ;;
    -*) usage >&2; exit 1 ;;
esac

here=$(cd "$(dirname "$0")" && pwd)
UADK_PREFIX=${UADK_PREFIX:-/usr/local}
UADK_LIBDIR=${UADK_LIBDIR:-$UADK_PREFIX/lib}

# The linker looks for libcrypto.so. A module normally has only the SONAME.
openssl_libdir()
{
    if [ -n "${OPENSSL_LIBDIR:-}" ]; then
        printf '%s\n' "$OPENSSL_LIBDIR"
    elif [ -f "$1/lib/$2" ]; then
        printf '%s\n' "$1/lib"
    elif [ -f "$1/lib64/$2" ]; then
        printf '%s\n' "$1/lib64"
    fi
}

build()
{
    root=$(cd "$here/../../../.." && pwd)
    out=$root/kae_output/920lite
    inc=${UADK_INCLUDEDIR:-$UADK_PREFIX/include/uadk/v1}
    ssl_prefix=${OPENSSL_PREFIX:-/usr}
    ssl_lib=$(openssl_libdir "$ssl_prefix" libcrypto.so)
    if [ "$backend" != sw ] && [ -z "${OPENSSL_ENGINES:-}" ] && [ ! -f "$out/kae.so" ]; then
        bash "$root/build.sh" engine_920lite
    fi
    [ -f "$inc/wd.h" ] && [ -f "$UADK_LIBDIR/libwd.so" ] ||
        die "Set UADK_PREFIX or UADK_INCLUDEDIR and UADK_LIBDIR to the 920Lite UADK v1 SDK."
    mkdir -p "$out"
    "${CC:-cc}" -O2 -std=gnu11 -Wall -Wextra -pthread -rdynamic \
        -I"$ssl_prefix/include" -I"$inc" "$here/perf.c" "$here/operations.c" "$here/offload.c" \
        ${ssl_lib:+-L"$ssl_lib"} -lcrypto -L"$UADK_LIBDIR" -Wl,--no-as-needed -lwd -Wl,--as-needed -ldl \
        -o "$out/kae_perf"
    cp "$here/run_perf.sh" "$out/run_perf.sh"
    echo "Built $out/kae_perf and $out/run_perf.sh" >&2
}

run_perf()
{
    # Scope the preload to kae_perf, including its startup check and all workers.
    LD_PRELOAD="$perf_preload" "$out/kae_perf" "$@" "$backend"
}

backend=${PERF_BACKEND:-both}
case $backend in
    both) label_backend='hw + sw' ;;
    hw|sw) label_backend=$backend ;;
    *) die "PERF_BACKEND must be both, hw or sw" ;;
esac
ms=${PERF_MS:-3000}
sizes=${SEC_BYTES:-"1024 4096 65536"}
case $ms in *[!0-9]*|0*) die "Invalid PERF_MS" ;; esac
[ "$ms" -le 3600000 ] || die "PERF_MS must be in 1..3600000"
case $sizes in *[0-9]*) ;; *) die "SEC_BYTES must contain at least one size" ;; esac
for size in $sizes; do
    case $size in *[!0-9]*|0*) die "Invalid SEC_BYTES: $size" ;; esac
    [ "$size" -ge 512 ] && [ "$size" -le 262144 ] && [ $((size % 16)) -eq 0 ] ||
        die "SEC_BYTES must be multiples of 16 in 512..262144"
done

if [ "$action" != plan ]; then
    out=$here
    if [ -f "$here/perf.c" ]; then
        build
    elif [ "$action" = build ]; then
        die "Use --build-only from the source directory."
    fi
    [ "$action" != build ] || exit 0

    export OPENSSL_CONF=/dev/null OPENSSL_ENGINES="${OPENSSL_ENGINES:-$out}"
    perf_preload=${LD_PRELOAD:-}
    ssl_lib=
    if [ -n "${OPENSSL_LIBDIR:-}" ]; then
        crypto=${OPENSSL_LIBDIR%/}/libcrypto.so.1.1
        case $crypto in
            *:*|*[[:space:]]*) die "OPENSSL_LIBDIR cannot contain spaces or colons for LD_PRELOAD" ;;
        esac
        [ -f "$crypto" ] && [ -r "$crypto" ] || die "Cannot read $crypto. Check OPENSSL_LIBDIR."
        perf_preload="$crypto${perf_preload:+:$perf_preload}"
    elif [ -n "${OPENSSL_PREFIX:-}" ]; then
        ssl_lib=$(openssl_libdir "$OPENSSL_PREFIX" libcrypto.so.1.1)
    fi
    export LD_LIBRARY_PATH="${ssl_lib:+$ssl_lib:}$OPENSSL_ENGINES:$UADK_LIBDIR${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
    [ -x "$out/kae_perf" ] || die "Missing executable $out/kae_perf"
    [ "$backend" = sw ] || [ -r "$OPENSSL_ENGINES/kae.so" ] ||
        die "Set OPENSSL_ENGINES to the directory containing kae.so"
    # glibc can ignore an invalid preload and fall back to a system library.
    libs=$(LD_TRACE_LOADED_OBJECTS=1 run_perf --check)
    printf '%s\n' "$libs" | grep -E 'lib(crypto|wd)\.so' >&2 || :
    if [ -n "${OPENSSL_LIBDIR:-}" ]; then
        case $libs in
            *"libcrypto.so.1.1 => "*) die "Loader resolved a separate libcrypto.so.1.1. Check $crypto." ;;
            *"$crypto ("*) ;;
            *) die "Could not verify the preload of $crypto." ;;
        esac
    fi
    run_perf --check
    [ "$action" != check ] || exit 0
    csv=${1:-"kae_perf_920lite_$(date +%Y%m%d_%H%M%S).csv"}
    header='algorithm,operation,bytes,mode,workers,hw_ops_per_sec,hw_MiB_per_sec,sw_ops_per_sec,sw_MiB_per_sec,speedup'
    (set -C; echo "$header" > "$csv") ||
        die "Cannot create $csv. Choose a new writable path."
fi

failed=0
run_case()
{
    label="$mode x $workers  $1${2:+  $2 B}  [$label_backend]"
    if [ "$action" = plan ]; then
        echo "$label"
        return
    fi
    echo "$label" >&2
    if ! run_perf "$1" "${2:-0}" "$mode" "$workers" "$ms" "$csv"; then
        echo "FAILED: $label" >&2
        failed=$((failed + 1))
    fi
}

# Use a fresh engine per algorithm/configuration to release its cached queues.
for mode in thread process; do
    for workers in 1 4 8; do
        for alg in rsa-1024 rsa-2048 rsa-4096 sm2 ecdsa-p256 ecdsa-p384 ecdsa-p521; do
            run_case "$alg"
        done

        for size in $sizes; do
            for alg in aes-128-cbc aes-192-cbc aes-256-cbc aes-128-ofb aes-192-ofb aes-256-ofb \
                       aes-128-gcm aes-192-gcm aes-256-gcm sm4-cbc sm4-ofb sm4-gcm sm3 sha256 hmac-sm3; do
                run_case "$alg" "$size"
            done
        done
    done
done

[ "$action" != plan ] || exit 0
[ "$failed" -eq 0 ] || die "$failed group(s) had failures. Successful measurements are in $csv"
echo "CSV: $csv"
