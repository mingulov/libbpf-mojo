#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Confine the test process and its descendants; no tracing/ptrace privilege."""
import ctypes as C
import os
import sys


def main():
    lib = C.CDLL("libseccomp.so.2")
    lib.seccomp_init.argtypes = [C.c_uint32]
    lib.seccomp_init.restype = C.c_void_p
    lib.seccomp_release.argtypes = [C.c_void_p]
    lib.seccomp_syscall_resolve_name.argtypes = [C.c_char_p]
    lib.seccomp_rule_add.argtypes = [C.c_void_p, C.c_uint32, C.c_int, C.c_uint]
    lib.seccomp_load.argtypes = [C.c_void_p]
    # Stable libseccomp actions (SCMP_ACT_ALLOW and SCMP_ACT_KILL_PROCESS).
    ctx = lib.seccomp_init(0x7fff0000)
    if not ctx:
        raise SystemExit("cannot initialize passive-test syscall guard")
    try:
        for name in (b"bpf", b"perf_event_open"):
            number = lib.seccomp_syscall_resolve_name(name)
            if number < 0 or lib.seccomp_rule_add(ctx, 0x80000000, number, 0):
                raise SystemExit("cannot forbid " + name.decode())
        if lib.seccomp_load(ctx):
            raise SystemExit("cannot activate passive-test syscall guard")
    finally:
        lib.seccomp_release(ctx)
    os.execvp(sys.argv[1], sys.argv[1:])


if __name__ == "__main__":
    main()
