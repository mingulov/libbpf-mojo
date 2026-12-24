# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Owns one loaded object and its links, and does what its input says.

Usage: attach_driver OBJECT BRIDGE

It reads one command per line and answers each with one line, "ok ..." or
"error OPERATION DOMAIN CODE MESSAGE". Links are numbered from 0 in the
order they were made.

    xdp PROGRAM INTERFACE MODE
    uprobe|uretprobe PROGRAM BINARY FUNCTION OFFSET PID   ("-": no function)
    counts            the six counters
    call COUNT        call getppid of the C library in this process
    close NUMBER      close one link
    release           close the views, then give up the object
"""
from std.ffi import external_call
from std.pathlib import Path
from std.sys import argv

from libbpf_mojo.error import LmbError
from libbpf_mojo.link import Link, attach_uprobe, attach_uretprobe, attach_xdp
from libbpf_mojo.maps import lookup_u64
from libbpf_mojo.object import MapView, Object


def attach(
    mut object: Object, words: List[String], numbers: List[Int]
) raises LmbError -> Link:
    var program = object.program(words[1])
    if words[0] == "xdp":
        return attach_xdp(program, words[2], UInt32(numbers[3]))
    var function = words[3] if words[3] != "-" else String("")
    if words[0] == "uprobe":
        return attach_uprobe(
            program, words[2], function, UInt64(numbers[4]), Int32(numbers[5])
        )
    return attach_uretprobe(
        program, words[2], function, UInt64(numbers[4]), Int32(numbers[5])
    )


def number(word: String) -> Int:
    try:
        return Int(word)
    except:
        return -1


def main() raises:
    var args = argv()
    var elf = Path(args[1]).read_bytes()
    var objects = List[Object]()
    objects.append(Object.open_with_lib(Span(elf), args[2]))
    objects[0].load()
    var counts = List[MapView]()
    counts.append(objects[0].map("counts"))
    var links = List[Link]()
    print("ok loaded", flush=True)
    while True:
        var line: String
        try:
            line = input()
        except:
            break
        var words = List[String]()
        var numbers = List[Int]()
        for word in line.split():
            words.append(String(word))
            numbers.append(number(String(word)))
        try:
            if words[0] == "counts":
                var reply = String("ok")
                for key in range(6):
                    reply += " " + String(lookup_u64(counts[0], UInt32(key)))
                print(reply, flush=True)
                continue
            if words[0] == "call":
                for _ in range(numbers[1]):
                    _ = external_call["getppid", Int32]()
            elif words[0] == "close":
                links[numbers[1]].close()
            elif words[0] == "release":
                counts[0].close()
                _ = counts.pop()
                _ = objects.pop()
            else:
                links.append(attach(objects[0], words, numbers))
            print("ok", flush=True)
        except error:
            print("error", error.operation, error.domain, error.code,
                  error.message, flush=True)
