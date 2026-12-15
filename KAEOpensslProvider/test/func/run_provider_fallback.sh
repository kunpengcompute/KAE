#!/usr/bin/env bash
set -euo pipefail

test_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
work=$(mktemp -d "${TMPDIR:-$PWD}/kae-provider-fallback.XXXXXX")
trap 'rm -rf -- "$work"' EXIT

case "${1:-queue}" in
    context) fixture=provider_context_unavailable ;;
    device) fixture=provider_device_unavailable ;;
    queue) fixture=provider_queue_unavailable ;;
    request) fixture=provider_request_rejected ;;
    *) printf 'Unknown fallback test %s\n' "$1" >&2; exit 2 ;;
esac
"${CC:-cc}" -shared -fPIC -Wall -Wextra -Werror \
    "$test_dir/$fixture.c" -o "$work/reject.so"

export LD_PRELOAD="$work/reject.so${LD_PRELOAD:+:$LD_PRELOAD}"
case "${1:-queue}" in
    request)
        bash "$test_dir/run_provider_internal.sh" provider_request
        KAE_TEST_AEAD_REQUEST_REJECTED=1 bash "$test_dir/run_provider_internal.sh" provider_legacy_aead
        bash "$test_dir/run_cipher_stream.sh"
        ;;
    context)
        KAE_TEST_AEAD_CONTEXT_UNAVAILABLE=1 bash "$test_dir/run_provider_internal.sh" provider_legacy_aead
        for test in cipher_stream rsa_compat sm2_dh_compat; do
            bash "$test_dir/run_${test}.sh"
        done
        ;;
    device)
        KAE_TEST_NO_ACCELERATORS=1 bash "$test_dir/run_provider_internal.sh" provider_runtime
        for test in rsa_compat sm2_dh_compat; do
            bash "$test_dir/run_${test}.sh"
        done
        ;;
    queue)
        for test in digest_stream cipher_stream rsa_compat sm2_dh_compat; do
            bash "$test_dir/run_${test}.sh"
        done
        ;;
esac
