# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Read program metadata through the real bridge. Never load the object."""

from std.pathlib import Path
from std.sys import argv, exit

from libbpf_mojo.object import Object


def main() raises:
    var args = argv()
    if len(args) != 4:
        print("usage: inspect BRIDGE ELF PROGRAM")
        exit(2)
    var elf = Path(args[2]).read_bytes()
    try:
        var obj = Object.open_with_lib(Span(elf), args[1])
        var view = obj.program(args[3])
        var info = view.info()
        view.close()
        obj.close()
        print(
            "program=" + args[3] + " type=" + String(info.prog_type)
            + " instructions=" + String(info.insn_count)
        )
    except e:
        print("inspect: object/bridge error: domain=", e.domain,
              "code=", e.code, e.message)
        exit(1)
