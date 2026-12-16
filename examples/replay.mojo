# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Replay two synthetic samples in Mojo without opening a native library."""

from libbpf_mojo import Frame, decode_frame


def bytes_processed(frame: Frame) raises -> UInt64:
    # Our application defines the payload: one little-endian 64-bit counter.
    if len(frame.payload) != 8:
        raise Error("expected an eight-byte counter")
    var value = UInt64(0)
    for i in range(8):
        value |= UInt64(frame.payload[i]) << UInt64(8 * i)
    return value


def main() raises:
    var storage = List[UInt8](length=16, fill=0)
    storage[0] = 8  # Eight-byte payload.
    storage[4] = 1  # Framing version 1. Reserved bytes stay zero.
    storage[8] = 1
    storage[14] = 32  # The first sample is 2**53 + 1.
    var first = decode_frame(Span(storage), 0, UInt32(len(storage)))

    # Reuse the same input buffer. The first frame owns its payload.
    storage[9] = 16  # Add 4096 bytes to the cumulative count.
    var second = decode_frame(Span(storage), 0, UInt32(len(storage)))

    var before = bytes_processed(first)
    var after = bytes_processed(second)
    if after < before:
        raise Error("counter reset or wrapped")
    var delta = String("(delta: ") + String(after - before) + ")"
    print("Bytes processed:", before, "->", after, delta)
