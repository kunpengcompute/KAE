#!/bin/sh
# Keep the original entry point for callers in func_test/src.
set -eu

cd "$(dirname "$0")"
exec sh ../build.sh "$@"
