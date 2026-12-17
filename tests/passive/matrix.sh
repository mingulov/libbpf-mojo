#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# Runs inside the prepared CI image without capabilities or networking.
set -euo pipefail
export LC_ALL=C MODULAR_TELEMETRY_ENABLED=0
[[ $(id -u) != 0 && $(uname -m) == x86_64 ]]
[[ -z $(tail -n +2 /proc/net/route) ]]
grep -Eq '^CapEff:[[:space:]]+0+$' /proc/self/status
for unused in bpftool patchelf clang mojo; do
    ! command -v "$unused" >/dev/null || { echo "unexpected ambient $unused" >&2; exit 1; }
done
# This log is the image-specific evidence; do not infer support from vendor strings.
cat /etc/os-release
uname -m
getconf GNU_LIBC_VERSION
for tool in cc cmake make pkg-config pixi python3; do "$tool" --version | sed -n '1p'; done
pkg-config --modversion libelf zlib
pixi run --manifest-path checkout/pixi.toml --frozen mojo --version
git -C checkout rev-parse HEAD
test ! -e archive/.git
work=$PWD
for tree in checkout archive; do
    echo "source=$tree"
    cd "$work/$tree"
    test ! -e build
    pixi run --frozen mojo run -I src examples/replay.mojo |
        grep -Fx 'Bytes processed: 9007199254740993 -> 9007199254745089 (delta: 4096)'
    # Log invocations of a real selected compiler; merely finding it in CMakeCache is not evidence.
    printf '#!/bin/sh\nprintf "%%s\\n" "$*" >>"$HOME/%s.cc-log"\nexec /usr/bin/cc "$@"\n' "$tree" > "$HOME/$tree-cc"
    chmod +x "$HOME/$tree-cc"
    export CC="$HOME/$tree-cc"
    # Adds irreversible restrictions only to this unprivileged process tree.
    python3 tests/passive/no-kernel.py bash tests/passive/first-use.sh
    grep -F 'libbpf.c' "$HOME/$tree.cc-log" >/dev/null
    grep -F 'session.c' "$HOME/$tree.cc-log" >/dev/null
    before=$(sha256sum build/passive/libbpf_mojo.so.1)
    count=$(wc -l < "$HOME/$tree.cc-log")
    ./tools/build --bridge
    [[ "$before" == "$(sha256sum build/passive/libbpf_mojo.so.1)" ]]
    [[ "$count" == "$(wc -l < "$HOME/$tree.cc-log")" ]]
    test ! -e build/build-receipt.json
    if ./tools/build --check-toolchain > "$HOME/$tree-full.log" 2>&1; then
        echo 'unexpected full-toolchain pass on a developer machine' >&2; exit 1
    fi
    grep -Fx 'FAIL bpftool: command not found: bpftool' "$HOME/$tree-full.log"
    grep -Fx 'FAIL patchelf: command not found: patchelf' "$HOME/$tree-full.log"
    if [[ "$tree" == archive ]]; then
        # Independently supplied SDK path: activation provisions the same
        # compiler, but the documented commands run Mojo directly, not the
        # repository wrapper or Pixi as the Mojo command.
        python3 tests/passive/no-kernel.py pixi run --frozen bash -ec '
            set -o pipefail
            mojo run -I src examples/replay.mojo |
                grep -Fx "Bytes processed: 9007199254740993 -> 9007199254745089 (delta: 4096)"
            mojo run -I src examples/inspect/main.mojo "$PWD/build/passive/libbpf_mojo.so.1" \
                "$PWD/examples/inspect/demo.elf" inspect_demo |
                grep -Fx "program=inspect_demo type=6 instructions=2"
        '
        echo "PASS: Git-free archive with directly invoked, separately activated SDK"
    fi
    echo "PASS: $tree replay, selected-CC bridge, warm rebuild, default/relocated input, refusals; BPF/perf forbidden"
done
