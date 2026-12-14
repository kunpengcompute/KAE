#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) Huawei Technologies Co., Ltd. 2021-2021. All rights reserved.
set -eu

cd "$(dirname "$0")"
name=googletest-release-1.11.0
if [ -d "$name" ]; then
    if [ -f "$name/googletest/src/gtest-all.cc" ] && [ -f "$name/googletest/include/gtest/gtest.h" ]; then
        exit 0
    fi
    echo "Incomplete GoogleTest source directory: $name" >&2
    exit 1
fi

work=$(mktemp -d .googletest-download.XXXXXX)
trap 'rm -rf "$work"' 0
url=${GTEST_DOWNLOAD_URL:-https://codeload.github.com/google/googletest/zip/refs/tags/release-1.11.0}
if [ -f "$name.zip" ]; then
    cp "$name.zip" "$work/gtest.zip"
elif command -v curl >/dev/null 2>&1; then
    curl -fsSL --retry 2 "$url" -o "$work/gtest.zip"
else
    wget -O "$work/gtest.zip" "$url"
fi
echo "353571c2440176ded91c2de6d6cd88ddd41401d14692ec1f99e35d013feda55a  $work/gtest.zip" | sha256sum -c -
unzip -q "$work/gtest.zip" -d "$work"
[ -f "$work/$name/googletest/src/gtest-all.cc" ]
mv "$work/$name" .
