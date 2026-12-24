# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""examples/xdp/count.bpf.c in Mojo, for the MojoBPF compiler."""

from mojobpf.maps import ArrayMap
from mojobpf.packet import XdpCtx, packet_len

comptime counters = ArrayMap["counters", UInt64, 2]


@inline(.always)
def add(key: UInt32, amount: UInt64):
    var value = counters.lookup(key)
    if value:
        value.add(amount)


@export
def count_packets(ctx: MutPointer[UInt8, MutAnyOrigin]) abi("C") -> Int32:
    add(0, 1)
    add(1, UInt64(packet_len(XdpCtx.from_ctx(ctx))))
    return 2
