# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Open a session through LMB_NATIVE_LIB and report the outcome."""
from libbpf_mojo import LmbError, Session


def main():
    var elf = List[UInt8]()
    for _ in range(64):
        elf.append(UInt8(0))
    try:
        var session = Session.open(Span(elf), String("events"), UInt32(4096))
        print("OPENED", session.is_closed())
    except e:
        print("OPEN-ERROR", e.operation, e.domain, e.code)
