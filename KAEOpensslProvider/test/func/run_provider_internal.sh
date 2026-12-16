#!/usr/bin/env bash
set -euo pipefail

: "${OPENSSL_PREFIX:?Set OPENSSL_PREFIX to the matching OpenSSL installation}"
: "${OPENSSL_MODULES:?Set OPENSSL_MODULES to the instrumented Provider module directory}"
test_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
provider_src="$test_dir/../../src"
work=$(mktemp -d "${TMPDIR:-$PWD}/kae-provider-internal.XXXXXX")
trap 'rm -rf -- "$work"' EXIT

libdir="$OPENSSL_PREFIX/lib"
[[ -f "$libdir/libcrypto.so" ]] || libdir="$OPENSSL_PREFIX/lib64"
export LD_LIBRARY_PATH="$OPENSSL_MODULES:$libdir${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export OPENSSL_CONF="${OPENSSL_CONF:-/dev/null}"
unset LD_RUN_PATH

if [[ $# -eq 0 ]]; then
    set -- provider_ffc provider_encoding provider_api provider_legacy_aead provider_adapter provider_runtime provider_padding provider_dispatch
fi
for test in "$@"; do
    case "$test" in
        provider_ffc|provider_encoding|provider_api|provider_legacy_aead|provider_adapter|provider_runtime|provider_padding|provider_dispatch|provider_request) ;;
        *) printf 'Unknown Provider test %s\n' "$test" >&2; exit 2 ;;
    esac
    "${CC:-cc}" -O2 -g -Wall -Wextra -Werror -pthread -I"$OPENSSL_PREFIX/include" \
        -I"$provider_src/provider/prov_nosva/internal" -I"$provider_src/provider/prov_nosva" \
        -I"$provider_src/adapter/nosva/algorithm/cipher" \
        -I"$provider_src/adapter/nosva/algorithm/pkey" -I"$provider_src/adapter/nosva/wdwarp" \
        -I"$provider_src/adapter/common" -I"$provider_src/adapter/nosva/async" \
        "$test_dir/${test}_test.c" -L"$OPENSSL_MODULES" -l:kae_provider.so \
        -L"$libdir" -lcrypto -o "$work/$test"
    timeout 120 "$work/$test"
done
