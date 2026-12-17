#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# First-time user acceptance. Never loads or attaches a BPF program.
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
cd "$tmp"
"$root/tools/build" --bridge
test -f "$root/build/passive/libbpf_mojo.so.1"
test ! -e "$root/build/passive/fixtures"
"$root/tools/inspect" | grep -Fx 'program=inspect_demo type=6 instructions=2'
cp "$root/examples/inspect/demo.elf" './my object.elf'
cp "$root/build/passive/libbpf_mojo.so.1" './my bridge.so'
"$root/tools/inspect" --bridge './my bridge.so' './my object.elf' inspect_demo |
    grep -Fx 'program=inspect_demo type=6 instructions=2'
reject() {
    local expected=$1; shift
    if "$@" >log 2>&1; then echo "unexpected success: $*" >&2; return 1; fi
    grep -F "$expected" log >/dev/null || { cat log >&2; return 1; }
}
printf 'not an ELF\n' > malformed
printf 'int unrelated(void) {return 1;}\n' | "${CC:-cc}" -shared -fPIC -x c - -o unrelated.so
reject 'inspect: object/bridge error' "$root/tools/inspect" malformed inspect_demo
reject 'inspect: object/bridge error' "$root/tools/inspect" './my object.elf' nonexistent_program
reject 'inspect: bridge not found' "$root/tools/inspect" --bridge ./absent './my object.elf' inspect_demo
reject 'inspect: object/bridge error' "$root/tools/inspect" --bridge ./unrelated.so './my object.elf' inspect_demo
