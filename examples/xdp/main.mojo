# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Count the packets a network interface receives.

Usage: xdp_main BRIDGE OBJECT INTERFACE [SECONDS]

Loads the object, attaches its program to the interface and prints the
counters once a second, for SECONDS or until interrupted. The program is
detached when this process ends, however it ends. BRIDGE is the path of
libbpf_mojo.so.1. It is an argument because attaching needs root, and a
privileged process never takes its library from the environment.
"""
from std.pathlib import Path
from std.sys import argv, exit
from std.time import sleep

from libbpf_mojo.link import attach_xdp
from libbpf_mojo.maps import lookup_u64
from libbpf_mojo.object import Object


def main() raises:
    var args = argv()
    if len(args) != 4 and len(args) != 5:
        print("usage: xdp_main BRIDGE OBJECT INTERFACE [SECONDS]")
        exit(2)
    var seconds = Int(args[4]) if len(args) == 5 else 0
    var elf = Path(args[2]).read_bytes()
    try:
        var object = Object.open_with_lib(Span(elf), args[1])
        for name in object.program_names():
            print("program", name)
        for name in object.map_names():
            print("map", name)
        object.load()
        var program = object.program("count_packets")
        var counters = object.map("counters")
        var link = attach_xdp(program, args[3])
        print("attached to", args[3], flush=True)
        var elapsed = 0
        while seconds == 0 or elapsed < seconds:
            sleep(1.0)
            elapsed += 1
            print(
                "packets", lookup_u64(counters, 0),
                "bytes", lookup_u64(counters, 1), flush=True,
            )
        link.close()
        print("detached")
    except error:
        print("xdp:", error.message, "(code " + String(error.code) + ")")
        exit(1)
